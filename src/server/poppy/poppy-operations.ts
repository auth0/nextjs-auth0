import { InvalidRequestError } from "../../errors/index.js";
import type { PoppyContext } from "../../types/index.js";
import type {
  ParseLoginInitiationOptions,
  PoppyDiscoveryDocument,
  PoppyLoginInitiation
} from "../../types/poppy.js";
import type { CookieContext } from "../engine/adapters/context.js";
import type { EngineSetup } from "../engine/create-engine.js";

/**
 * Whether the `poppy` option is set. Without it nothing Poppy-specific runs and the discovery
 * paths belong to the app.
 */
export function isPoppyEnabled({ config }: EngineSetup): boolean {
  return !!config.options.poppy;
}

/**
 * Who is driving the request. A person, always, when the `poppy` option is not set. The engine's
 * `key` is left out: the context holds the claims of the join and the state.
 */
export async function getPoppyContext(
  setup: EngineSetup,
  ctx: CookieContext
): Promise<PoppyContext> {
  if (!isPoppyEnabled(setup)) {
    return { kind: "human" };
  }
  const engine = await setup.getEngine();
  const context = await setup.errors.callEngine("login", () =>
    engine.poppy.getContext(ctx)
  );
  if (context.kind === "agent") {
    const { key: _key, ...agent } = context;
    return agent;
  }
  return context;
}

/**
 * The document the website serves at `path` (`/.well-known/poppy.json` or
 * `/.well-known/oauth-protected-resource`), or `undefined` for any other path or when `poppy` is
 * not set.
 */
export async function getPoppyDiscoveryDocument(
  setup: EngineSetup,
  path: string
): Promise<PoppyDiscoveryDocument | undefined> {
  if (!isPoppyEnabled(setup)) {
    return undefined;
  }
  const engine = await setup.getEngine();
  return setup.errors.callEngine("login", () =>
    engine.poppy.getDiscoveryDocument(path)
  );
}

/**
 * Checks the query of a login request that Auth0's browser join sent. An `iss` that is not the
 * issuer this app uses is an `InvalidRequestError`: the login says it comes from another issuer,
 * so it is refused and does not run as a normal login.
 */
export async function parsePoppyLoginInitiation(
  setup: EngineSetup,
  url: URL,
  options: ParseLoginInitiationOptions
): Promise<PoppyLoginInitiation> {
  const engine = await setup.getEngine();
  try {
    return await setup.errors.callEngine("login", () =>
      engine.poppy.parseLoginInitiation(url, options)
    );
  } catch (e) {
    if ((e as { code?: unknown } | null)?.code === "issuer_validation_error") {
      // The text holds no value from the request, so it is safe to show.
      throw new InvalidRequestError((e as Error).message);
    }
    throw e;
  }
}
