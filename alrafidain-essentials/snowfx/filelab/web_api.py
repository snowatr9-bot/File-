"""HTTP routes. `api` is the application's Api object (authentication, audit log, database)."""
import os

from starlette.responses import JSONResponse
from starlette.routing import Route

from .service import MAX_BATCH_BYTES, Service


def routes(api):
    service = Service(api.store.conn)

    def fail(exc):
        return JSONResponse({"error": str(exc).strip("'")}, status_code=404 if isinstance(exc, KeyError) else 400)

    async def create(request):
        u = api.user(request, "analyst")
        return JSONResponse({"id": service.create(u["id"])})

    async def upload(request):
        u = api.user(request, "analyst")              # checked before the body is read
        try:
            path, batch = service.target(request.path_params["id"], u["id"], request.query_params.get("name", ""))
            with open(path, "xb") as out:
                async for chunk in request.stream():
                    batch["bytes"] += len(chunk)
                    if batch["bytes"] > MAX_BATCH_BYTES:
                        raise ValueError("more than 2 GB in one scan")
                    out.write(chunk)
        except OSError:
            return fail(ValueError("file could not be stored (duplicate name, or blocked by antivirus)"))
        except (KeyError, ValueError) as exc:
            return fail(exc)
        return JSONResponse({"ok": True})

    async def start(request):
        u = api.user(request, "analyst")
        clam = os.environ.get("SNOWFX_CLAMSCAN"), os.environ.get("SNOWFX_CLAMDB")
        try:
            service.start(request.path_params["id"], u["id"], clamav=clam if all(clam) else None,
                          yara_rules=os.environ.get("SNOWFX_YARA_RULES"),
                          hash_list=os.environ.get("SNOWFX_HASHLIST"))
        except (KeyError, ValueError) as exc:
            return fail(exc)
        api.store.audit(u["username"], "filelab.scan", {"batch": request.path_params["id"][:8]})
        return JSONResponse({"ok": True})

    async def status(request):
        u = api.user(request, "analyst")
        try:
            b = service.get(request.path_params["id"], u["id"])
        except KeyError as exc:
            return fail(exc)
        return JSONResponse({"state": b["state"], "progress": b["progress"], "report": b["report"]})

    async def cancel(request):
        u = api.user(request, "analyst")
        try:
            service.get(request.path_params["id"], u["id"])["cancel"].set()
        except KeyError as exc:
            return fail(exc)
        return JSONResponse({"ok": True})

    base = "/api/labs/file/batch"
    return [Route(base, create, methods=["POST"]), Route(base + "/{id}/upload", upload, methods=["POST"]),
            Route(base + "/{id}/start", start, methods=["POST"]), Route(base + "/{id}", status, methods=["GET"]),
            Route(base + "/{id}/cancel", cancel, methods=["POST"])]
