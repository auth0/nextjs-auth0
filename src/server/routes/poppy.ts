import { NextRequest, NextResponse } from "next/server.js";

import { readContext } from "../engine/adapters/context.js";
import type { EngineSetup } from "../engine/create-engine.js";
import {
  getPoppyContext,
  getPoppyDiscoveryDocument,
  isPoppyEnabled
} from "../poppy/poppy-operations.js";
import { addCacheControlHeadersForSession } from "../utils/cache-control.js";

/**
 * Route: GET /auth/poppy-context. Who is driving the request, for the browser's
 * `poppy.getContext()`: the same value as the server's `auth0.poppy.getContext()`. Answers 404
 * unless `poppy` is set, and 401 when the context cannot be read.
 */
export async function handlePoppyContext(
  req: NextRequest,
  setup: EngineSetup
): Promise<NextResponse> {
  if (!isPoppyEnabled(setup)) {
    return new NextResponse("Not found", { status: 404 });
  }

  let context;
  try {
    const { ctx } = await readContext(req);
    context = await getPoppyContext(setup, ctx);
  } catch {
    return new NextResponse(null, { status: 401 });
  }

  const res = NextResponse.json(context);
  addCacheControlHeadersForSession(res);
  return res;
}

/**
 * Route: GET /.well-known/poppy.json and GET /.well-known/oauth-protected-resource, the two files
 * agents read. They are answered as the engine builds them, outside any session handling, so no
 * cookie is set or rolled.
 */
export function handlePoppyDiscovery(path: string) {
  return async (
    _req: NextRequest,
    setup: EngineSetup
  ): Promise<NextResponse> => {
    const document = await getPoppyDiscoveryDocument(setup, path);
    if (!document) {
      return new NextResponse("Not found", { status: 404 });
    }
    return new NextResponse(document.body, {
      status: document.status,
      headers: document.headers
    });
  };
}
