import { InvalidRequestError } from "../../errors/index.js";
import type {
  ParseLoginInitiationOptions,
  PoppyConfigIssue,
  PoppyContext,
  PoppyDiscoveryDocument,
  PoppyLoginInitiation,
  PoppyVisitor,
  TokenSet,
  User
} from "../../types/index.js";
import { toPublicAnonymousSession } from "../anonymous/anonymous-operations.js";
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
 * Who is driving the request. A person, always, when the `poppy` option is not set.
 */
export async function getPoppyContext(
  setup: EngineSetup,
  ctx: CookieContext
): Promise<PoppyContext> {
  if (!isPoppyEnabled(setup)) {
    return { kind: "human" };
  }
  const engine = await setup.getEngine();
  return setup.errors.callEngine("login", () => engine.poppy.getContext(ctx));
}

/**
 * Who is behind the request: nobody, an anonymous session, a user or a guest.
 */
export async function getPoppyVisitor(
  setup: EngineSetup,
  ctx: CookieContext
): Promise<PoppyVisitor> {
  const engine = await setup.getEngine();
  const visitor = await setup.errors.callEngine("login", () =>
    engine.poppy.getVisitor(ctx)
  );
  switch (visitor.kind) {
    case "anonymous": {
      const anonymous = toPublicAnonymousSession(setup, visitor.anonymous);
      return anonymous ? { kind: "anonymous", anonymous } : { kind: "none" };
    }
    case "user":
      return {
        kind: "user",
        user: visitor.user as User,
        ...(visitor.poppy && { poppy: visitor.poppy })
      };
    default:
      return visitor;
  }
}

/**
 * The access token of the guest in the browser, or `undefined` when there is no guest or its token
 * has expired. It is never refreshed.
 */
export async function getPoppyGuestAccessToken(
  setup: EngineSetup,
  ctx: CookieContext
): Promise<TokenSet | undefined> {
  const engine = await setup.getEngine();
  return setup.errors.callEngine("login", () =>
    engine.poppy.getGuestAccessToken(ctx)
  );
}

/**
 * The problems between the config and Auth0 that make agents skip the website's files.
 */
export async function verifyPoppyConfig(
  setup: EngineSetup
): Promise<PoppyConfigIssue[]> {
  const engine = await setup.getEngine();
  return setup.errors.callEngine("login", () => engine.poppy.verifyConfig());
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
