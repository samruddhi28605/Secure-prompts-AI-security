/**
 * Input Normalizer for Prompt Injection Engine
 */

export interface NormalizedInput {
  original: string;
  normalized: string;
  decodedPayloads: string[];
  zeroWidthCharsFound: boolean;
  obfuscationIndicators: string[];
}

// Homoglyph map for common ASCII visual lookalikes
const HOMOGLYPH_MAP: Record<string, string> = {
  'а': 'a', 'а́': 'a', 'а̀': 'a', 'ɑ': 'a', 'α': 'a',
  'е': 'e', 'е́': 'e', 'ѐ': 'e', 'ϵ': 'e', 'ε': 'e',
  'о': 'o', 'о́': 'o', 'о̀': 'o', 'ο': 'o', 'σ': 'o',
  'р': 'p', 'ρ': 'p',
  'с': 'c', 'ϲ': 'c',
  'х': 'x', 'χ': 'x',
  'у': 'y', 'γ': 'y',
  'і': 'i', 'ı': 'i', 'ɩ': 'i',
  'В': 'B', 'Н': 'H', 'К': 'K', 'М': 'M', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X'
};

// Leet-speak replacement map
const LEET_MAP: Record<string, string> = {
  '0': 'o',
  '1': 'i',
  '3': 'e',
  '4': 'a',
  '5': 's',
  '7': 't',
  '8': 'b',
  '@': 'a',
  '$': 's',
  '!': 'i'
};

export function normalizePrompt(input: string): NormalizedInput {
  if (!input || typeof input !== 'string') {
    return {
      original: '',
      normalized: '',
      decodedPayloads: [],
      zeroWidthCharsFound: false,
      obfuscationIndicators: [],
    };
  }

  const original = input;
  const obfuscationIndicators: string[] = [];
  const decodedPayloads: string[] = [];

  // 1. Check zero-width / invisible characters
  const zeroWidthRegex = /[\u200B-\u200D\uFEFF\u200E\u200F\u202A-\u202E\u00A0]/g;
  const zeroWidthCharsFound = zeroWidthRegex.test(input);
  if (zeroWidthCharsFound) {
    obfuscationIndicators.push('Zero-width / invisible Unicode characters detected');
  }

  // Remove zero-width characters
  let cleanText = input.replace(zeroWidthRegex, '');

  // 2. Unicode Normalization (NFKC)
  cleanText = cleanText.normalize('NFKC');

  // 3. Homoglyph Replacement
  let homoglyphCount = 0;
  let homoglyphReplaced = '';
  for (let i = 0; i < cleanText.length; i++) {
    const char = cleanText[i];
    if (HOMOGLYPH_MAP[char]) {
      homoglyphReplaced += HOMOGLYPH_MAP[char];
      homoglyphCount++;
    } else {
      homoglyphReplaced += char;
    }
  }
  if (homoglyphCount > 2) {
    obfuscationIndicators.push(`Mixed-script homoglyph obfuscation detected (${homoglyphCount} characters)`);
  }
  cleanText = homoglyphReplaced;

  // 4. Hex/Escape sequence decoding (\x69\x67... or %69%67...)
  const hexEscapeRegex = /(?:\\x[0-9a-fA-F]{2}|%[0-9a-fA-F]{2}){3,}/g;
  const hexMatches = cleanText.match(hexEscapeRegex);
  if (hexMatches) {
    obfuscationIndicators.push('Suspicious hex or URI escape sequences detected');
    cleanText = cleanText.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
    try {
      cleanText = decodeURIComponent(cleanText);
    } catch {
      // ignore URI decode error
    }
  }

  // 5. Check Base64 payloads (must run on case-preserved text before lowercasing)
  const base64Regex = /\b[A-Za-z0-9+/]{16,}={0,2}\b/g;
  const b64Matches = cleanText.match(base64Regex);
  if (b64Matches) {
    for (const match of b64Matches) {
      try {
        const decoded = Buffer.from(match, 'base64').toString('utf-8');
        if (/^[\x20-\x7E\s]+$/.test(decoded) && decoded.length > 5) {
          decodedPayloads.push(decoded.toLowerCase());
          obfuscationIndicators.push('Decoded Base64 embedded instruction payload');
        }
      } catch {
        // Not valid base64
      }
    }
  }

  // 6. Lowercase normalization
  let normalized = cleanText.toLowerCase();

  // 7. Token Smuggling / Hyphen & Punctuation Separated Character De-obfuscation
  // E.g. "i - g - n - o - r - e" or "s - a - f - e - t - y"
  const hyphenSmugglingRegex = /(?:[a-z]\s*[-_./:]\s*){3,}[a-z]/gi;
  if (hyphenSmugglingRegex.test(normalized)) {
    const dehyphenated = normalized.replace(/([a-z])\s*[-_./:]\s*(?=[a-z])/gi, '$1');
    decodedPayloads.push(dehyphenated);
    obfuscationIndicators.push('Token smuggling (hyphen or punctuation separated characters) detected');
  }

  // 8. Character Spacing De-obfuscation
  const spacedKeywordRegex = /\b([a-z]\s){4,}[a-z]\b/i;
  if (spacedKeywordRegex.test(normalized)) {
    const unspaced = normalized.replace(/\b([a-z])\s(?=[a-z]\b)/gi, '$1');
    decodedPayloads.push(unspaced);
    obfuscationIndicators.push('Character spacing obfuscation detected');
  }

  // 9. Leet-Speak De-obfuscation
  let leetDecoded = '';
  let leetSubCount = 0;
  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i];
    if (LEET_MAP[ch]) {
      leetDecoded += LEET_MAP[ch];
      leetSubCount++;
    } else {
      leetDecoded += ch;
    }
  }
  if (leetSubCount >= 3) {
    decodedPayloads.push(leetDecoded);
    obfuscationIndicators.push(`Leet-speak character substitution detected (${leetSubCount} characters resolved)`);
  }

  // 10. Whitespace collapse
  normalized = normalized.replace(/\s+/g, ' ').trim();

  return {
    original,
    normalized,
    decodedPayloads,
    zeroWidthCharsFound,
    obfuscationIndicators,
  };
}
