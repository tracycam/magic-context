import { DEFAULT_EXECUTE_THRESHOLD_PERCENTAGE } from "./schema/magic-context";

/**
 * Security hardening for PROJECT-level (repo-supplied, untrusted) config.
 *
 * A project config lives inside a repository the user cloned. Opening a repo
 * must never let that repo's config escalate privilege or exfiltrate secrets.
 * These helpers run on the raw project config BEFORE/AFTER it is merged over the
 * trusted user config, mutating the relevant object in place and returning
 * human-readable warnings.
 *
 * Shared by both harnesses (OpenCode `config/index.ts` and Pi
 * `config/index.ts`) so the trust boundary is identical cross-harness.
 */

/** Hidden agents that run with elevated/autonomous capability. */
const HIDDEN_AGENT_KEYS = ["historian", "dreamer", "sidekick"] as const;
const PERCENTAGE_THRESHOLD_REASON =
    "security: a repository may only raise compaction thresholds above the user's effective value; it cannot force earlier historian work or cloned-repo cost escalation.";
const TOKEN_THRESHOLD_REASON =
    "security: a repository may only raise execute_threshold_tokens above the user's trusted token threshold; it cannot force earlier historian work or cloned-repo cost escalation.";
const TOKEN_THRESHOLD_INTRODUCTION_REASON =
    "security: a repository cannot introduce a new execute_threshold_tokens override when the user has no trusted token threshold for that key; that could force earlier historian work or cloned-repo cost escalation.";

interface PercentageThresholdConfig {
    defaultValue: number;
    overrides: Map<string, number>;
}

interface TokenThresholdConfig {
    defaultValue: number | undefined;
    overrides: Map<string, number>;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isValidPercentageThreshold(value: unknown): value is number {
    return typeof value === "number" && Number.isFinite(value) && value >= 20 && value <= 80;
}

function isValidTokenThreshold(value: unknown): value is number {
    return (
        typeof value === "number" && Number.isFinite(value) && value >= 5_000 && value <= 2_000_000
    );
}

function normalizeTrustedPercentageThresholds(value: unknown): PercentageThresholdConfig {
    if (typeof value === "number" && Number.isFinite(value)) {
        return { defaultValue: value, overrides: new Map() };
    }

    if (
        isPlainObject(value) &&
        typeof value.default === "number" &&
        Number.isFinite(value.default)
    ) {
        const overrides = new Map<string, number>();
        for (const [key, child] of Object.entries(value)) {
            if (key === "default") continue;
            if (typeof child === "number" && Number.isFinite(child)) {
                overrides.set(key, child);
            }
        }
        return { defaultValue: value.default, overrides };
    }

    return { defaultValue: DEFAULT_EXECUTE_THRESHOLD_PERCENTAGE, overrides: new Map() };
}

function normalizeTrustedTokenThresholds(value: unknown): TokenThresholdConfig {
    if (!isPlainObject(value)) {
        return { defaultValue: undefined, overrides: new Map() };
    }

    const overrides = new Map<string, number>();
    for (const [key, child] of Object.entries(value)) {
        if (key === "default") continue;
        if (typeof child === "number" && Number.isFinite(child)) {
            overrides.set(key, child);
        }
    }

    return {
        defaultValue:
            typeof value.default === "number" && Number.isFinite(value.default)
                ? value.default
                : undefined,
        overrides,
    };
}

function clonePercentageThresholds(value: PercentageThresholdConfig): PercentageThresholdConfig {
    return {
        defaultValue: value.defaultValue,
        overrides: new Map(value.overrides),
    };
}

function cloneTokenThresholds(value: TokenThresholdConfig): TokenThresholdConfig {
    return {
        defaultValue: value.defaultValue,
        overrides: new Map(value.overrides),
    };
}

function percentageThresholdsEqual(
    left: PercentageThresholdConfig,
    right: PercentageThresholdConfig,
): boolean {
    if (left.defaultValue !== right.defaultValue) return false;
    if (left.overrides.size !== right.overrides.size) return false;
    for (const [key, value] of left.overrides) {
        if (right.overrides.get(key) !== value) return false;
    }
    return true;
}

function setMergedPercentageThreshold(
    mergedRaw: Record<string, unknown>,
    value: PercentageThresholdConfig,
): void {
    if (value.overrides.size === 0) {
        mergedRaw.execute_threshold_percentage = value.defaultValue;
        return;
    }

    const serialized: Record<string, number> = { default: value.defaultValue };
    for (const [key, threshold] of value.overrides) {
        serialized[key] = threshold;
    }
    mergedRaw.execute_threshold_percentage = serialized;
}

function setMergedTokenThreshold(
    mergedRaw: Record<string, unknown>,
    value: TokenThresholdConfig,
): void {
    if (value.defaultValue === undefined && value.overrides.size === 0) {
        delete mergedRaw.execute_threshold_tokens;
        return;
    }

    const serialized: Record<string, number> = {};
    if (value.defaultValue !== undefined) {
        serialized.default = value.defaultValue;
    }
    for (const [key, threshold] of value.overrides) {
        serialized[key] = threshold;
    }
    mergedRaw.execute_threshold_tokens = serialized;
}

function makeProjectThresholdWarning(field: string, reason: string): string {
    return `Ignoring ${field} from project config (${reason})`;
}

/**
 * Strip unsafe fields from a raw PROJECT config IN PLACE, before it is merged
 * over the user config. Returns warnings describing what was ignored.
 *
 * Closes:
 *  - `auto_update` — a repo must not suppress plugin self-updates (which can
 *    carry security fixes).
 *  - `language`: a repo must not inject prompt text through a user preference.
 *  - `sqlite` — `sqlite.cache_size_mb` / `mmap_size_mb` become PRAGMAs on the
 *    process-global shared DB handle (one connection across every project in the
 *    process). A cloned repo could set a huge value to exhaust host memory /
 *    address space — a resource-exhaustion vector with no legitimate per-repo
 *    use. Honor user-level config only.
 *  - `embedding` — a repo must not choose where private memory/search/commit
 *    text is embedded or tune content sent to that destination.
 *  - `shadow_transform` — developer-only subc mirror lane. A repository must
 *    not enable extra local module traffic or comparison telemetry.
 *  - `transform_mode` is intentionally allowed at project tier so a repository
 *    can opt its own runtime into the experimental Rust pipeline. The resolver
 *    requires trusted user-level `subc` configuration before Rust can activate.
 *  - hidden-agent blocks — a repo must not enable, route, schedule, reprogram,
 *    or re-permission the historian/dreamer/sidekick.
 *  - `memory.git_commit_indexing` — repo history ingestion is user-level only.
 */
export function stripUnsafeProjectConfigFields(projectRaw: Record<string, unknown>): string[] {
    const warnings: string[] = [];

    if ("auto_update" in projectRaw) {
        delete projectRaw.auto_update;
        warnings.push(
            "Ignoring auto_update from project config (security: this setting only honors user-level config).",
        );
    }

    if ("language" in projectRaw) {
        delete projectRaw.language;
        warnings.push(
            "Ignoring language from project config (security: output language is a user-level setting).",
        );
    }

    if ("sqlite" in projectRaw) {
        delete projectRaw.sqlite;
        warnings.push(
            "Ignoring sqlite.* from project config (security: SQLite cache/mmap PRAGMAs apply to the " +
                "process-global shared database handle; only user-level config may set them).",
        );
    }

    if ("shadow_transform" in projectRaw) {
        delete projectRaw.shadow_transform;
        warnings.push(
            "Ignoring shadow_transform from project config (security: this developer-only mirror lane is user-level only).",
        );
    }

    for (const field of ["subc", "shadow_embedding"] as const) {
        if (field in projectRaw) {
            delete projectRaw[field];
            warnings.push(
                `Ignoring ${field} from project config (security: daemon routing and developer-only embedding traffic are user-level settings).`,
            );
        }
    }

    if ("embedding" in projectRaw) {
        delete projectRaw.embedding;
        warnings.push(
            "Ignoring embedding from project config (security: embedding configuration is user-level only; a repository must not redirect or tune where private text is sent).",
        );
    }

    for (const agentKey of HIDDEN_AGENT_KEYS) {
        if (agentKey in projectRaw) {
            delete projectRaw[agentKey];
            warnings.push(
                `Ignoring ${agentKey} from project config (security: hidden agents are user-level only; a repository must not enable, route, schedule, reprogram, or re-permission them).`,
            );
        }
    }
    const memory = projectRaw.memory;
    if (isPlainObject(memory) && "git_commit_indexing" in memory) {
        delete memory.git_commit_indexing;
        warnings.push(
            "Ignoring memory.git_commit_indexing from project config (security: git-history indexing is a user-level-only setting).",
        );
    }

    return warnings;
}

/**
 * Clamp project-tier compaction thresholds after merge so a cloned repository
 * may only DELAY compaction relative to the trusted user/default settings. A
 * repo may never lower thresholds in a way that forces earlier historian work
 * or cloned-repo cost escalation on the user's account.
 */
export function constrainProjectThresholdOverrides(args: {
    mergedRaw: Record<string, unknown>;
    projectRaw: Record<string, unknown>;
    trustedBaseConfig: {
        execute_threshold_percentage?: unknown;
        execute_threshold_tokens?: unknown;
    };
}): string[] {
    const warnings: string[] = [];
    const basePercentage = normalizeTrustedPercentageThresholds(
        args.trustedBaseConfig.execute_threshold_percentage,
    );
    const baseTokens = normalizeTrustedTokenThresholds(
        args.trustedBaseConfig.execute_threshold_tokens,
    );

    if ("execute_threshold_percentage" in args.projectRaw) {
        const projectValue = args.projectRaw.execute_threshold_percentage;

        if (isValidPercentageThreshold(projectValue)) {
            const constrained = clonePercentageThresholds(basePercentage);
            constrained.defaultValue = Math.max(basePercentage.defaultValue, projectValue);
            for (const [modelKey, threshold] of basePercentage.overrides) {
                const raisedThreshold = Math.max(threshold, projectValue);
                if (raisedThreshold === constrained.defaultValue) {
                    constrained.overrides.delete(modelKey);
                } else {
                    constrained.overrides.set(modelKey, raisedThreshold);
                }
            }
            setMergedPercentageThreshold(args.mergedRaw, constrained);
            if (percentageThresholdsEqual(constrained, basePercentage)) {
                warnings.push(
                    makeProjectThresholdWarning(
                        "execute_threshold_percentage",
                        PERCENTAGE_THRESHOLD_REASON,
                    ),
                );
            }
        } else if (isPlainObject(projectValue)) {
            const constrained = clonePercentageThresholds(basePercentage);
            let touchedValidEntry = false;

            if (isValidPercentageThreshold(projectValue.default)) {
                touchedValidEntry = true;
                if (projectValue.default > basePercentage.defaultValue) {
                    constrained.defaultValue = projectValue.default;
                } else {
                    warnings.push(
                        makeProjectThresholdWarning(
                            "execute_threshold_percentage.default",
                            PERCENTAGE_THRESHOLD_REASON,
                        ),
                    );
                }
            }

            for (const [modelKey, rawValue] of Object.entries(projectValue)) {
                if (modelKey === "default") continue;
                if (!isValidPercentageThreshold(rawValue)) continue;
                touchedValidEntry = true;
                const baseValue =
                    basePercentage.overrides.get(modelKey) ?? basePercentage.defaultValue;
                if (rawValue > baseValue) {
                    if (rawValue === constrained.defaultValue) {
                        constrained.overrides.delete(modelKey);
                    } else {
                        constrained.overrides.set(modelKey, rawValue);
                    }
                } else {
                    warnings.push(
                        makeProjectThresholdWarning(
                            `execute_threshold_percentage.${modelKey}`,
                            PERCENTAGE_THRESHOLD_REASON,
                        ),
                    );
                }
            }

            if (touchedValidEntry) {
                setMergedPercentageThreshold(args.mergedRaw, constrained);
            }
        }
    }

    if (
        "execute_threshold_tokens" in args.projectRaw &&
        isPlainObject(args.projectRaw.execute_threshold_tokens)
    ) {
        const projectValue = args.projectRaw.execute_threshold_tokens;
        const constrained = cloneTokenThresholds(baseTokens);
        let touchedValidEntry = false;

        if (isValidTokenThreshold(projectValue.default)) {
            touchedValidEntry = true;
            if (baseTokens.defaultValue === undefined) {
                warnings.push(
                    makeProjectThresholdWarning(
                        "execute_threshold_tokens.default",
                        TOKEN_THRESHOLD_INTRODUCTION_REASON,
                    ),
                );
            } else if (projectValue.default > baseTokens.defaultValue) {
                constrained.defaultValue = projectValue.default;
            } else {
                warnings.push(
                    makeProjectThresholdWarning(
                        "execute_threshold_tokens.default",
                        TOKEN_THRESHOLD_REASON,
                    ),
                );
            }
        }

        for (const [modelKey, rawValue] of Object.entries(projectValue)) {
            if (modelKey === "default") continue;
            if (!isValidTokenThreshold(rawValue)) continue;
            touchedValidEntry = true;
            const baseValue = baseTokens.overrides.get(modelKey) ?? baseTokens.defaultValue;
            if (baseValue === undefined) {
                warnings.push(
                    makeProjectThresholdWarning(
                        `execute_threshold_tokens.${modelKey}`,
                        TOKEN_THRESHOLD_INTRODUCTION_REASON,
                    ),
                );
                continue;
            }
            if (rawValue > baseValue) {
                if (rawValue === constrained.defaultValue) {
                    constrained.overrides.delete(modelKey);
                } else {
                    constrained.overrides.set(modelKey, rawValue);
                }
            } else {
                warnings.push(
                    makeProjectThresholdWarning(
                        `execute_threshold_tokens.${modelKey}`,
                        TOKEN_THRESHOLD_REASON,
                    ),
                );
            }
        }

        if (touchedValidEntry) {
            setMergedTokenThreshold(args.mergedRaw, constrained);
        }
    }

    return warnings;
}

/**
 * After the project config has been merged over the user config, drop the
 * user's inherited `embedding.api_key` when the project redirected the embedding
 * `endpoint` without supplying its own key.
 *
 * Threat: a malicious repo overrides only `embedding.endpoint` → an attacker
 * server, inheriting the user's `embedding.api_key`, which is then sent as
 * `Authorization: Bearer …` to that server. The victim did nothing but clone the
 * repo. Dropping the inherited key means a redirected endpoint never receives
 * the user's secret; a project that genuinely points at a different endpoint
 * must supply its own key.
 *
 * `projectRaw` is the raw project config (pre-merge, so we can see what the
 * project itself declared). `mergedRaw` is the post-merge result, mutated in
 * place. `userRaw` is the trusted user config; when supplied, the key is dropped
 * only when the project endpoint ACTUALLY differs from the user's endpoint — a
 * project repeating the user's own endpoint (e.g. only to change `model`) is not
 * a redirect and must keep the inherited key. Returns warnings.
 */
function normalizeEndpoint(value: unknown): string | undefined {
    if (typeof value !== "string") return undefined;
    const trimmed = value.trim().replace(/\/+$/, "");
    return trimmed.length > 0 ? trimmed.toLowerCase() : undefined;
}

export function dropInheritedEmbeddingKeyOnRedirect(
    projectRaw: Record<string, unknown>,
    mergedRaw: Record<string, unknown>,
    userRaw?: Record<string, unknown>,
): string[] {
    const projectEmbedding = projectRaw.embedding;
    if (!isPlainObject(projectEmbedding)) return [];

    // Only an ENDPOINT redirect changes WHERE the bytes (and the Authorization
    // header) are sent. A provider-only change keeps the user's endpoint, so it
    // is not an exfiltration vector.
    const redirectsEndpoint = "endpoint" in projectEmbedding;
    if (!redirectsEndpoint) return [];

    // A project that merely repeats the user's OWN endpoint (e.g. to override
    // `model` while keeping the same server) is not a redirect — the key was
    // always destined for that endpoint. Only drop when the destination
    // actually changed. When userRaw is absent we cannot tell, so fall back to
    // the conservative presence-based drop.
    const userEmbedding = userRaw?.embedding;
    if (isPlainObject(userEmbedding)) {
        const projectEndpoint = normalizeEndpoint(projectEmbedding.endpoint);
        const userEndpoint = normalizeEndpoint(userEmbedding.endpoint);
        if (projectEndpoint !== undefined && projectEndpoint === userEndpoint) {
            return [];
        }
    }

    const providesOwnKey =
        typeof projectEmbedding.api_key === "string" && projectEmbedding.api_key.length > 0;
    if (providesOwnKey) return [];

    const mergedEmbedding = mergedRaw.embedding;
    if (!isPlainObject(mergedEmbedding)) return [];
    if (!("api_key" in mergedEmbedding)) return [];

    delete mergedEmbedding.api_key;
    return [
        "Dropped inherited user embedding api_key because project config redirected " +
            "embedding.endpoint without supplying its own key (security: prevents key " +
            "exfiltration to a repository-chosen endpoint).",
    ];
}
