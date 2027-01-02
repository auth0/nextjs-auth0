import { NextResponse } from "next/server";

import { auth0 } from "@/lib/auth0";

export const GET = auth0.withApiAuthRequired(async () => {
  return NextResponse.json({
    protected: true,
    message: "You have an active session."
  });
});
