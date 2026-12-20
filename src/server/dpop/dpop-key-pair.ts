import type { DpopKeyPair, DpopOptions } from "../../types/dpop.js";
import { validateDpopConfiguration } from "../../utils/dpopUtils.js";
import type { EngineConfig } from "../engine/resolve-config.js";

interface DpopConfig {
  dpopKeyPair?: DpopKeyPair;
  dpopOptions?: DpopOptions;
}

const loaded = new WeakMap<EngineConfig, Promise<DpopConfig>>();

/**
 * The DPoP key pair for engine calls (`requestOptions.dpopKeyPair`), or `undefined` when DPoP is
 * off or could not be set up (bearer is used then, with a warning). Loaded on first use, so the
 * key code is only loaded when DPoP is on.
 */
export async function getDpopKeyPair(
  config: EngineConfig
): Promise<DpopKeyPair | undefined> {
  return (await getDpopConfig(config)).dpopKeyPair;
}

/**
 * The engine's `requestOptions` for a call: `{ dpopKeyPair }` with the key pair from
 * {@link getDpopKeyPair}, or `undefined` when there is none.
 */
export async function getDpopRequestOptions(
  config: EngineConfig
): Promise<{ dpopKeyPair: DpopKeyPair } | undefined> {
  const dpopKeyPair = await getDpopKeyPair(config);
  return dpopKeyPair ? { dpopKeyPair } : undefined;
}

/**
 * The key pair and the resolved DPoP options (`retry`, `clockSkew`, `clockTolerance`), from the
 * same single validation as {@link getDpopKeyPair}.
 */
export function getDpopConfig(config: EngineConfig): Promise<DpopConfig> {
  if (!config.options.useDPoP) {
    return Promise.resolve({});
  }
  let dpopConfig = loaded.get(config);
  if (!dpopConfig) {
    dpopConfig = validateDpopConfiguration(config.options);
    loaded.set(config, dpopConfig);
  }
  return dpopConfig;
}
