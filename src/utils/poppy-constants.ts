/** Fixed by the Poppy spec and RFC 9728, so not configurable like `routes`. */
export const POPPY_DISCOVERY_PATH = "/.well-known/poppy.json";
export const PROTECTED_RESOURCE_METADATA_PATH =
  "/.well-known/oauth-protected-resource";

/** The guest subject Auth0 gives an agent's signed-out (guest) login. */
export const DEFAULT_POPPY_GUEST_SUBJECT_PREFIX = "anon_poppy@";
