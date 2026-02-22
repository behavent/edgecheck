import { runEdgeCheck, type EdgeCheckConfig } from '@edgecheck/core';
import { NextResponse } from 'next/server';

function getErrorPayload(error: unknown): { code: string; message: string; details?: string } {
  if (error instanceof TypeError && error.cause != null) {
    const cause = error.cause as { code?: string; message?: string };
    const detail = cause?.message ?? (typeof cause === 'string' ? cause : String(cause));
    return {
      code: cause?.code ?? 'NETWORK_ERROR',
      message: error.message,
      details: detail
    };
  }
  if (error instanceof Error) {
    const message = error.message || 'EdgeCheck failed';
    const details = error.cause != null
      ? (error.cause instanceof Error ? error.cause.message : String(error.cause))
      : undefined;
    const code =
      (error as { code?: string }).code ??
      ('cause' in error && error.cause && typeof (error.cause as { code?: string }).code === 'string'
        ? (error.cause as { code: string }).code
        : 'EDGECHECK_ERROR');
    return { code, message, details };
  }
  return { code: 'UNKNOWN_ERROR', message: String(error), details: undefined };
}

export async function POST(request: Request) {
  try {
    const body = await request.json().catch((e) => {
      throw Object.assign(new Error('Invalid JSON in request body'), { code: 'VALIDATION_ERROR' as const, cause: e });
    });
    const config = body as Partial<EdgeCheckConfig>;
    const canaryDomain = config.canaryDomain ?? 'canary.behavent.io';
    const diagEndpoint = config.diagEndpoint ?? 'https://diag.behavent.io/v1/ping';
    const fullConfig: EdgeCheckConfig = {
      canaryDomain,
      diagEndpoint,
      expectedCanaries: config.expectedCanaries,
      connectivityUrls: config.connectivityUrls,
      dohResolvers: config.dohResolvers,
      timeoutsMs: config.timeoutsMs,
      runs: config.runs
    };
    const report = await runEdgeCheck(fullConfig);
    return NextResponse.json(report);
  } catch (error) {
    let { code, message, details } = getErrorPayload(error);
    if (code === 'ENOTFOUND' || (details && /getaddrinfo ENOTFOUND/.test(details))) {
      message = `DNS lookup failed: ${message}. The diag host (e.g. diag.behavent.io) must resolve from this server — add a CNAME for it in Cloudflare DNS if needed.`;
    }
    return NextResponse.json(
      {
        error: message,
        code,
        ...(details && { details })
      },
      { status: 500 }
    );
  }
}
