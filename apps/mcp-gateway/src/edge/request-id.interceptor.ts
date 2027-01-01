import { Injectable, NestInterceptor, ExecutionContext, CallHandler } from "@nestjs/common";
import { randomUUID } from "node:crypto";
import type { Observable } from "rxjs";
import type { Request, Response } from "express";

@Injectable()
export class RequestIdInterceptor implements NestInterceptor {
  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    const http = context.switchToHttp();
    const req = http.getRequest<Request & { requestId?: string }>();
    const res = http.getResponse<Response>();

    const existing = req.headers["x-request-id"];
    const requestId =
      typeof existing === "string" && existing.trim().length > 0
        ? existing.trim()
        : randomUUID();

    req.requestId = requestId;
    res.setHeader("X-Request-Id", requestId);
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");

    return next.handle();
  }
}
