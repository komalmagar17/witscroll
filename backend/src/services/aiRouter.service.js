import { decryptSecret, maskSecret, randomUuid, sha256Hex } from '../utils/crypto.js';
import { logger } from '../utils/logger.js';
import { assertSafeOutboundUrl } from '../utils/ssrf.js';
import { BadRequestError, NotFoundError, ServiceUnavailableError } from '../utils/errors.js';

const PROVIDER_DEFAULTS = {
  gemini: {
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
    protocol: 'gemini',
  },
  groq: {
    baseUrl: 'https://api.groq.com/openai/v1',
    protocol: 'openai',
  },
  openrouter: {
    baseUrl: 'https://openrouter.ai/api/v1',
    protocol: 'openai',
  },
  mistral: {
    baseUrl: 'https://api.mistral.ai/v1',
    protocol: 'openai',
  },
  ollama: {
    protocol: 'openai',
  },
  custom: {
    protocol: 'openai',
  },
};

const INTENT_PRIORITY = {
  humor_fast: ['groq', 'gemini', 'openrouter', 'mistral', 'ollama', 'custom'],
  deep_analysis: ['gemini', 'openrouter', 'mistral', 'groq', 'ollama', 'custom'],
  multilingual: ['gemini', 'mistral', 'groq', 'openrouter', 'ollama', 'custom'],
  code_math: ['openrouter', 'gemini', 'groq', 'mistral', 'ollama', 'custom'],
};

export function classifyIntent(message, language = 'auto') {
  const text = String(message || '');
  const hasNonLatinScript = /[^\u0000-\u007F\u2000-\u206F]/.test(text);
  if ((language && language !== 'en' && language !== 'auto') || hasNonLatinScript) {
    return 'multilingual';
  }
  if (/\b(code|function|python|javascript|sql|algorithm|equation|formula|derive|proof|math|calculate|bug)\b/i.test(text)) {
    return 'code_math';
  }
  if (/\b(summar|overview|compare|contrast|detailed|deep|chapter|entire|whole|quiz|exam|outline|analyze|analyse)\b/i.test(text)) {
    return 'deep_analysis';
  }
  return 'humor_fast';
}

export function createAiRouterService(
  db,
  config,
  { fetchImpl = globalThis.fetch, assertUrlImpl = assertSafeOutboundUrl } = {},
) {
  const cooldowns = new Map(); // keyFingerprint -> timestamp ms when available again
  const rrIndex = new Map(); // provider -> rolling index
  let lastUsageStats = new Map(); // provider -> { successes, failures, lastError }

  function loadEnvCandidates() {
    const ai = config.ai;
    const pool = [];

    for (const key of ai.geminiKeys) {
      pool.push({
        source: 'env',
        provider: 'gemini',
        model: ai.geminiModel,
        baseUrl: PROVIDER_DEFAULTS.gemini.baseUrl,
        apiKey: key,
        protocol: 'gemini',
        allowLocal: false,
      });
    }
    for (const key of ai.groqKeys) {
      pool.push({
        source: 'env',
        provider: 'groq',
        model: ai.groqModel,
        baseUrl: PROVIDER_DEFAULTS.groq.baseUrl,
        apiKey: key,
        protocol: 'openai',
        allowLocal: false,
      });
    }
    for (const key of ai.openrouterKeys) {
      pool.push({
        source: 'env',
        provider: 'openrouter',
        model: ai.openrouterModel,
        baseUrl: PROVIDER_DEFAULTS.openrouter.baseUrl,
        apiKey: key,
        protocol: 'openai',
        allowLocal: false,
      });
    }
    for (const key of ai.mistralKeys) {
      pool.push({
        source: 'env',
        provider: 'mistral',
        model: ai.mistralModel,
        baseUrl: PROVIDER_DEFAULTS.mistral.baseUrl,
        apiKey: key,
        protocol: 'openai',
        allowLocal: false,
      });
    }
    if (ai.ollamaEnabled) {
      pool.push({
        source: 'env',
        provider: 'ollama',
        model: ai.ollamaModel,
        baseUrl: ai.ollamaBaseUrl,
        apiKey: 'ollama-local',
        protocol: 'openai',
        allowLocal: ai.allowLocalOllama,
      });
    }
    if (ai.customBaseUrl && ai.customModel && ai.customKeys.length > 0) {
      for (const key of ai.customKeys) {
        pool.push({
          source: 'env',
          provider: 'custom',
          model: ai.customModel,
          baseUrl: ai.customBaseUrl,
          apiKey: key,
          protocol: 'openai',
          allowLocal: false,
        });
      }
    }
    return pool;
  }

  function loadDbCandidates() {
    const rows = db
      .prepare('SELECT id, provider, base_url, model, encrypted_key FROM ai_provider_keys WHERE is_active = 1')
      .all();

    const pool = [];
    for (const row of rows) {
      try {
        const apiKey = decryptSecret(row.encrypted_key, config.masterEncryptionKey);
        const defaults = PROVIDER_DEFAULTS[row.provider] || PROVIDER_DEFAULTS.custom;
        const model =
          row.model ||
          (row.provider === 'gemini'
            ? config.ai.geminiModel
            : row.provider === 'groq'
              ? config.ai.groqModel
              : row.provider === 'openrouter'
                ? config.ai.openrouterModel
                : row.provider === 'mistral'
                  ? config.ai.mistralModel
                  : config.ai.customModel);

        const baseUrl = row.base_url || defaults.baseUrl;
        if (!baseUrl || !model) continue;

        pool.push({
          source: 'db',
          keyId: row.id,
          provider: row.provider,
          model,
          baseUrl,
          apiKey,
          protocol: defaults.protocol,
          allowLocal: false,
        });
      } catch (err) {
        logger.error('Failed to decrypt DB AI key', { keyId: row.id, error: err.message });
      }
    }
    return pool;
  }

  function getFingerprint(candidate) {
    return sha256Hex(`${candidate.provider}:${candidate.model}:${candidate.apiKey}`);
  }

  function isCoolingDown(candidate) {
    const until = cooldowns.get(getFingerprint(candidate)) || 0;
    return until > Date.now();
  }

  function markCooldown(candidate, multiplier = 1) {
    const ms = config.ai.keyCooldownSeconds * 1000 * multiplier;
    cooldowns.set(getFingerprint(candidate), Date.now() + ms);
  }

  function rotateList(provider, list) {
    if (list.length <= 1) return list;
    const start = (rrIndex.get(provider) || 0) % list.length;
    rrIndex.set(provider, (start + 1) % list.length);
    return [...list.slice(start), ...list.slice(0, start)];
  }

  function orderCandidates(allCandidates, intent, requestedProvider = 'auto') {
    const grouped = new Map();
    for (const c of allCandidates) {
      if (!grouped.has(c.provider)) grouped.set(c.provider, []);
      grouped.get(c.provider).push(c);
    }

    const basePriority = INTENT_PRIORITY[intent] || INTENT_PRIORITY.humor_fast;
    const priority =
      requestedProvider && requestedProvider !== 'auto'
        ? [requestedProvider, ...basePriority.filter((p) => p !== requestedProvider)]
        : basePriority;

    const healthy = [];
    const cooling = [];

    for (const provider of priority) {
      const items = rotateList(provider, grouped.get(provider) || []);
      for (const item of items) {
        if (isCoolingDown(item)) {
          cooling.push(item);
        } else {
          healthy.push(item);
        }
      }
    }

    // Prefer healthy keys; only fall back to cooling keys as a last resort
    return healthy.length > 0 ? healthy : cooling;
  }

  async function callGemini(candidate, messages, signal) {
    const base = candidate.baseUrl.replace(/\/+$/, '');
    const url = `${base}/models/${encodeURIComponent(candidate.model)}:generateContent`;

    await assertUrlImpl(url, {
      allowLocal: false,
      requireHttps: config.nodeEnv === 'production',
    });

    const systemMsg = messages.find((m) => m.role === 'system')?.content || '';
    const contents = messages
      .filter((m) => m.role !== 'system')
      .map((m) => ({
        role: m.role === 'assistant' ? 'model' : 'user',
        parts: [{ text: m.content }],
      }));

    const res = await fetchImpl(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': candidate.apiKey, // Never put API key in query string URL!
      },
      body: JSON.stringify({
        ...(systemMsg ? { systemInstruction: { parts: [{ text: systemMsg }] } } : {}),
        contents,
        generationConfig: {
          temperature: 0.75,
          maxOutputTokens: config.ai.maxOutputTokens,
        },
      }),
      signal,
    });

    if (!res.ok) {
      const err = new Error(`Gemini returned HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }

    const data = await res.json();
    const text = data?.candidates?.[0]?.content?.parts?.map((p) => p.text || '').join('').trim();
    if (!text) {
      throw new Error('Gemini returned an empty response');
    }
    return text;
  }

  async function callOpenAiCompatible(candidate, messages, signal) {
    const base = candidate.baseUrl.replace(/\/+$/, '');
    const url = `${base}/chat/completions`;

    await assertUrlImpl(url, {
      allowLocal: candidate.allowLocal,
      requireHttps: config.nodeEnv === 'production' && !candidate.allowLocal,
    });

    const headers = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${candidate.apiKey}`,
    };
    if (candidate.provider === 'openrouter') {
      headers['X-Title'] = config.appName;
    }

    const res = await fetchImpl(url, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        model: candidate.model,
        messages,
        temperature: 0.75,
        max_tokens: config.ai.maxOutputTokens,
      }),
      signal,
    });

    if (!res.ok) {
      const err = new Error(`${candidate.provider} returned HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }

    const data = await res.json();
    const text = data?.choices?.[0]?.message?.content?.trim();
    if (!text) {
      throw new Error(`${candidate.provider} returned an empty response`);
    }
    return text;
  }

  function recordStat(provider, ok, errorMsg = null) {
    const prev = lastUsageStats.get(provider) || { successes: 0, failures: 0, lastError: null };
    lastUsageStats.set(provider, {
      successes: prev.successes + (ok ? 1 : 0),
      failures: prev.failures + (ok ? 0 : 1),
      lastError: ok ? null : errorMsg,
    });
  }

  async function generate({ messages, userMessage, language = 'auto', preferredProvider = 'auto' }) {
    const intent = classifyIntent(userMessage, language);
    const allCandidates = [...loadEnvCandidates(), ...loadDbCandidates()];

    if (allCandidates.length === 0) {
      throw new ServiceUnavailableError(
        'No AI providers are configured yet. Add free-tier API keys (Gemini, Groq, OpenRouter, Mistral) or enable local Ollama in .env.',
        'AI_NOT_CONFIGURED',
      );
    }

    const ordered = orderCandidates(allCandidates, intent, preferredProvider);
    let attemptedCount = 0;

    for (const candidate of ordered) {
      attemptedCount += 1;
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), config.ai.requestTimeoutMs);

      try {
        const text =
          candidate.protocol === 'gemini'
            ? await callGemini(candidate, messages, controller.signal)
            : await callOpenAiCompatible(candidate, messages, controller.signal);

        clearTimeout(timeout);
        recordStat(candidate.provider, true);
        return {
          text,
          provider: candidate.provider,
          model: candidate.model,
          intent,
          attemptedCount,
        };
      } catch (err) {
        clearTimeout(timeout);
        const status = err?.status;
        const multiplier = status === 429 ? 2 : status === 401 || status === 403 ? 10 : 1;
        markCooldown(candidate, multiplier);
        recordStat(candidate.provider, false, err?.name === 'AbortError' ? 'timeout' : err?.message);
        logger.warn('AI provider call failed, failing over', {
          provider: candidate.provider,
          model: candidate.model,
          status: status || null,
          intent,
          error: err?.name === 'AbortError' ? 'timeout' : err?.message,
        });
      }
    }

    throw new ServiceUnavailableError(
      'All configured AI providers are temporarily busy or rate-limited. Please try again in a moment.',
      'AI_PROVIDERS_EXHAUSTED',
    );
  }

  /**
   * Public status summary — NEVER reveals API keys or key values.
   */
  function getPublicStatus() {
    const allCandidates = [...loadEnvCandidates(), ...loadDbCandidates()];
    const byProvider = new Map();

    for (const c of allCandidates) {
      if (!byProvider.has(c.provider)) {
        const stats = lastUsageStats.get(c.provider) || { successes: 0, failures: 0 };
        byProvider.set(c.provider, {
          provider: c.provider,
          model: c.model,
          keyCount: 0,
          healthyKeyCount: 0,
          successes: stats.successes,
          failures: stats.failures,
        });
      }
      const entry = byProvider.get(c.provider);
      entry.keyCount += 1;
      if (!isCoolingDown(c)) entry.healthyKeyCount += 1;
    }

    return {
      routingMode: 'smart-auto',
      totalConfiguredKeys: allCandidates.length,
      providers: [...byProvider.values()],
    };
  }

  /**
   * Admin key management: keys are encrypted with AES-256-GCM at rest.
   */
  async function addEncryptedKey({ provider, label, apiKey, model, baseUrl, createdBy }) {
    if (provider === 'custom' && !baseUrl) {
      throw new BadRequestError('baseUrl is required for custom OpenAI-compatible providers.', 'BASE_URL_REQUIRED');
    }
    if (baseUrl) {
      await assertUrlImpl(baseUrl, {
        allowLocal: false,
        requireHttps: config.nodeEnv === 'production',
      });
    }

    const id = randomUuid();
    const enc = encryptSecret(apiKey, config.masterEncryptionKey);
    const mask = maskSecret(apiKey);
    const nowIso = new Date().toISOString();

    db.prepare(`
      INSERT INTO ai_provider_keys (id, provider, label, base_url, model, encrypted_key, key_mask, is_active, created_by, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
    `).run(id, provider, label, baseUrl || null, model || null, enc, mask, createdBy || null, nowIso);

    return {
      id,
      provider,
      label,
      baseUrl: baseUrl || null,
      model: model || null,
      keyMask: mask,
      isActive: true,
      createdAt: nowIso,
    };
  }

  function listAdminKeys() {
    return db
      .prepare(`
        SELECT id, provider, label, base_url AS baseUrl, model, key_mask AS keyMask,
               is_active AS isActive, created_at AS createdAt
        FROM ai_provider_keys
        ORDER BY created_at DESC
      `)
      .all()
      .map((row) => ({ ...row, isActive: Boolean(row.isActive) }));
  }

  function deleteAdminKey(id) {
    const res = db.prepare('DELETE FROM ai_provider_keys WHERE id = ?').run(id);
    if (res.changes === 0) {
      throw new NotFoundError('Provider key not found.', 'KEY_NOT_FOUND');
    }
    return { deleted: true, id };
  }

  return {
    generate,
    getPublicStatus,
    addEncryptedKey,
    listAdminKeys,
    deleteAdminKey,
    classifyIntent,
  };
}
