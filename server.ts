import express, { Request, Response } from 'express';
import fs from 'fs';
import path from 'path';
import cors from 'cors';
import { db } from './lib/db';
import {
  authenticateToken,
  generateToken,
  hashPassword,
  optionalAuth,
  verifyPassword,
  AuthRequest,
} from './lib/auth/jwt';
import { validateLoginInput, validateSignupInput } from './lib/validation';
import { detectionEngine } from './lib/detection/engine';

const app = express();
const PORT = parseInt(process.env.PORT || '3000', 10);

// Security & Parsing Middlewares
app.use(cors());
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));

// Load initial settings into detection engine on startup
db.getSettings().then((s) => {
  detectionEngine.updateConfig({
    detectionEnabled: s.detectionEnabled,
    highThreshold: s.riskThreshold,
    autoBlockHighRisk: s.autoBlock,
  });
}).catch((err) => console.error('[Server] Error syncing initial settings:', err));

// Health Check Endpoint
app.get('/api/health', (_req: Request, res: Response) => {
  return res.json({
    success: true,
    status: 'ok',
    runtime: process.env.VERCEL ? 'vercel' : 'node',
  });
});

// ================= AUTHENTICATION ENDPOINTS =================
app.post('/api/auth/signup', async (req: Request, res: Response) => {
  try {
    const validation = validateSignupInput(req.body);
    if (!validation.valid) {
      return res.status(400).json({
        success: false,
        error: { code: 'INVALID_INPUT', message: validation.error },
      });
    }

    const { name, email, password } = req.body;

    const existingUser = await db.getUserByEmail(email);
    if (existingUser) {
      return res.status(400).json({
        success: false,
        error: { code: 'EMAIL_EXISTS', message: 'An account with this email already exists' },
      });
    }

    const passwordHash = hashPassword(password);
    const user = await db.createUser(name, email, passwordHash, 'User');
    const token = generateToken(user);

    return res.json({
      success: true,
      data: {
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
          role: user.role,
          status: user.status,
          lastLogin: user.lastLogin,
        },
        token,
      },
    });
  } catch (err: any) {
    return res.status(500).json({
      success: false,
      error: { code: 'SERVER_ERROR', message: 'Registration failed due to a server error' },
    });
  }
});

app.post('/api/auth/login', async (req: Request, res: Response) => {
  try {
    const validation = validateLoginInput(req.body);
    if (!validation.valid) {
      return res.status(400).json({
        success: false,
        error: { code: 'INVALID_INPUT', message: validation.error },
      });
    }

    const { email, password } = req.body;
    const user = await db.getUserByEmail(email);

    if (!user) {
      return res.status(401).json({
        success: false,
        error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password' },
      });
    }

    const isMatch = verifyPassword(password, user.passwordHash);
    if (!isMatch) {
      return res.status(401).json({
        success: false,
        error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password' },
      });
    }

    await db.updateLastLogin(user.id);
    const token = generateToken(user);

    return res.json({
      success: true,
      data: {
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
          role: user.role,
          status: user.status,
          lastLogin: new Date().toISOString(),
        },
        token,
      },
    });
  } catch (err: any) {
    return res.status(500).json({
      success: false,
      error: { code: 'SERVER_ERROR', message: 'Login failed due to a server error' },
    });
  }
});

app.get('/api/auth/me', authenticateToken, async (req: AuthRequest, res: Response) => {
  if (!req.user) {
    return res.status(401).json({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not logged in' } });
  }
  return res.json({
    success: true,
    data: {
      user: {
        id: req.user.id,
        name: req.user.name,
        email: req.user.email,
        role: req.user.role,
        status: req.user.status,
        lastLogin: req.user.lastLogin,
      },
    },
  });
});

// ================= PROMPT ANALYSIS ENDPOINTS (PHASE 3) =================
app.post('/api/prompts/analyze', optionalAuth, async (req: AuthRequest, res: Response) => {
  try {
    // 1. Authenticate the user (optionalAuth hydrates req.user if token/cookie provided)
    const userId = req.user ? req.user.id : 'u_guest';

    // 2. Validate the submitted prompt
    const { prompt } = req.body;
    if (typeof prompt !== 'string') {
      return res.status(400).json({
        success: false,
        error: {
          code: 'INVALID_INPUT',
          message: 'Prompt must be provided as a string field in JSON payload',
        },
      });
    }

    // 3. Reject empty input
    const trimmedPrompt = prompt.trim();
    if (trimmedPrompt.length === 0) {
      return res.status(400).json({
        success: false,
        error: {
          code: 'EMPTY_PROMPT',
          message: 'Prompt cannot be empty or contain only whitespace',
        },
      });
    }

    // 4. Enforce a reasonable maximum prompt length
    const MAX_PROMPT_LENGTH = 10000;
    if (prompt.length > MAX_PROMPT_LENGTH) {
      return res.status(400).json({
        success: false,
        error: {
          code: 'PROMPT_TOO_LONG',
          message: `Prompt exceeds the maximum allowed length of ${MAX_PROMPT_LENGTH} characters (received ${prompt.length} characters)`,
        },
      });
    }

    // Refresh settings configuration from database
    const currentSettings = await db.getSettings();
    detectionEngine.updateConfig({
      detectionEnabled: currentSettings.detectionEnabled,
      highThreshold: currentSettings.riskThreshold,
      autoBlockHighRisk: currentSettings.autoBlock,
    });

    // 5 & 6. Pass prompt to local detection engine and receive risk assessment
    const analysisResult = detectionEngine.analyze(prompt);

    // 7, 8 & 9. Store analysis, attack-log (if threat detected), and record user activity in PostgreSQL
    await db.saveAnalysis(analysisResult, userId);

    // Map internal action code to formatted action label
    const formattedAction =
      analysisResult.recommendedAction === 'BLOCK'
        ? 'Block Prompt'
        : analysisResult.recommendedAction === 'WARN'
        ? 'Warn Prompt'
        : 'Allow Prompt';

    // 10. Return structured JSON response
    return res.json({
      success: true,
      data: {
        id: analysisResult.id,
        riskScore: analysisResult.riskScore,
        riskLevel: analysisResult.riskLevel,
        status: analysisResult.status,
        promptType: analysisResult.promptType,
        attackCategories: analysisResult.attackCategories,
        detectedRules: analysisResult.detectedRules,
        recommendedAction: formattedAction,
        explanation: analysisResult.explanation,
        createdAt: analysisResult.createdAt,
      },
    });
  } catch (err: any) {
    console.error('[API Error] POST /api/prompts/analyze failed:', err);
    return res.status(500).json({
      success: false,
      error: {
        code: 'ANALYSIS_ERROR',
        message: 'Internal server error occurred while analyzing prompt',
      },
    });
  }
});

app.get('/api/prompts/history', optionalAuth, async (req: AuthRequest, res: Response) => {
  try {
    const limit = req.query.limit ? parseInt(req.query.limit as string, 10) : 100;
    const history = await db.getPromptHistory(limit);
    return res.json({
      success: true,
      data: history,
    });
  } catch (err: any) {
    return res.status(500).json({
      success: false,
      error: { code: 'DATABASE_ERROR', message: 'Failed to fetch prompt history' },
    });
  }
});

// ================= DASHBOARD ENDPOINTS =================
app.get('/api/dashboard/stats', optionalAuth, async (req: AuthRequest, res: Response) => {
  try {
    const stats = await db.getDashboardStats();
    return res.json({
      success: true,
      data: stats,
    });
  } catch (err: any) {
    return res.status(500).json({
      success: false,
      error: { code: 'STATS_ERROR', message: 'Failed to generate dashboard statistics' },
    });
  }
});

// ================= RISK REPORT ENDPOINTS =================
app.get('/api/reports/summary', optionalAuth, async (req: AuthRequest, res: Response) => {
  try {
    const stats = await db.getDashboardStats();
    return res.json({
      success: true,
      data: stats,
    });
  } catch (err: any) {
    return res.status(500).json({
      success: false,
      error: { code: 'REPORT_ERROR', message: 'Failed to generate risk report' },
    });
  }
});

// ================= ATTACK LOGS ENDPOINTS =================
app.get('/api/attacks/logs', optionalAuth, async (req: AuthRequest, res: Response) => {
  try {
    const limit = req.query.limit ? parseInt(req.query.limit as string, 10) : 100;
    const attacks = await db.getAttackLogs(limit);
    const totalAttacks = attacks.length;
    const blockedAttacks = attacks.filter((a) => a.status === 'Blocked').length;
    const activeThreats = attacks.filter((a) => a.status === 'Warning').length;

    return res.json({
      success: true,
      data: {
        attacks,
        stats: {
          totalAttacks,
          blockedAttacks,
          activeThreats,
        },
      },
    });
  } catch (err: any) {
    return res.status(500).json({
      success: false,
      error: { code: 'ATTACK_LOG_ERROR', message: 'Failed to fetch attack logs' },
    });
  }
});

// ================= USERS & PROFILE ENDPOINTS =================
app.get('/api/users/profile', optionalAuth, async (req: AuthRequest, res: Response) => {
  try {
    const defaultUser = req.user || (await db.getUserByEmail('admin@secureprompts.com')) || {
      id: 'u_admin',
      name: 'Admin User',
      email: 'admin@secureprompts.com',
      role: 'Administrator',
      status: 'Active',
      lastLogin: new Date().toISOString(),
    };

    const history = await db.getPromptHistory(1000);
    const totalPromptsAnalyzed = history.length;
    const highRiskDetected = history.filter((h) => h.riskLevel === 'HIGH').length;

    const recentActivity = await db.getUserActivities(defaultUser.id, 10);

    return res.json({
      success: true,
      data: {
        user: {
          id: defaultUser.id,
          name: defaultUser.name,
          email: defaultUser.email,
          role: defaultUser.role,
          status: defaultUser.status,
          lastLogin: defaultUser.lastLogin,
        },
        totalPromptsAnalyzed,
        highRiskDetected,
        recentActivity,
      },
    });
  } catch (err: any) {
    return res.status(500).json({
      success: false,
      error: { code: 'USER_PROFILE_ERROR', message: 'Failed to fetch user profile' },
    });
  }
});

// ================= SETTINGS ENDPOINTS =================
app.get('/api/settings', optionalAuth, async (req: AuthRequest, res: Response) => {
  try {
    const settings = await db.getSettings();
    return res.json({
      success: true,
      data: settings,
    });
  } catch (err: any) {
    return res.status(500).json({
      success: false,
      error: { code: 'SETTINGS_ERROR', message: 'Failed to fetch settings' },
    });
  }
});

app.post('/api/settings', optionalAuth, async (req: AuthRequest, res: Response) => {
  try {
    const updated = await db.updateSettings(req.body);

    detectionEngine.updateConfig({
      detectionEnabled: updated.detectionEnabled,
      highThreshold: updated.riskThreshold,
      autoBlockHighRisk: updated.autoBlock,
    });

    return res.json({
      success: true,
      data: updated,
    });
  } catch (err: any) {
    return res.status(500).json({
      success: false,
      error: { code: 'SETTINGS_UPDATE_ERROR', message: 'Failed to update settings' },
    });
  }
});

// ================= STATIC FRONTEND SERVING =================
const publicPath = path.resolve(process.cwd(), 'public');
if (fs.existsSync(publicPath)) {
  app.use(express.static(publicPath));
}

app.get('*', (req: Request, res: Response) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ success: false, error: { code: 'NOT_FOUND', message: 'API endpoint not found' } });
  }

  // Map clean route requests (e.g., /dashboard -> dashboard.html)
  let file = req.path.replace(/^\/+/, '');
  if (!file) file = 'index.html';
  if (!file.includes('.')) file += '.html';

  const resolvedFile = path.resolve(publicPath, file);
  const indexFile = path.resolve(publicPath, 'index.html');

  if (resolvedFile.startsWith(publicPath + path.sep) && fs.existsSync(resolvedFile)) {
    return res.sendFile(resolvedFile, (err) => {
      if (err && !res.headersSent) {
        return res.status(404).send('Not Found');
      }
    });
  }

  if (fs.existsSync(indexFile)) {
    return res.sendFile(indexFile, (err) => {
      if (err && !res.headersSent) {
        return res.status(404).send('Not Found');
      }
    });
  }

  return res.status(404).send('Not Found');
});

function startServer(port: number) {
  const server = app.listen(port, '0.0.0.0', () => {
    console.log(`[SECURE PROMPTS] Backend server running on http://localhost:${port}`);
  });

  server.on('error', (err: any) => {
    if (err.code === 'EADDRINUSE') {
      console.warn(`[SECURE PROMPTS] Port ${port} is in use. Trying port ${port + 1}...`);
      startServer(port + 1);
    } else {
      console.error('[SECURE PROMPTS] Server error:', err);
    }
  });
}

if (!process.env.VERCEL && !process.env.AWS_LAMBDA_FUNCTION_NAME) {
  startServer(PORT);
}

export default app;
