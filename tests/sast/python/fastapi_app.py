import subprocess

import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from sqlalchemy import text

api = FastAPI()
# ruleid: python-cors-any-origin-credentials
api.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
# ok: python-cors-any-origin-credentials
api.add_middleware(CORSMiddleware, allow_origins=["https://app.example.invalid"], allow_credentials=True)


@api.get("/items")
async def items(q: str, limit: int = 10):
    # ruleid: python-sql-injection
    stmt = text(f"SELECT * FROM items WHERE name LIKE '%{q}%'")
    # Formatting is a source on its own, so a validated int parameter in an f-string is still reported.
    # todook: python-sql-injection
    paged = text(f"SELECT * FROM items LIMIT {limit}")
    # ok: python-sql-injection
    bound = text("SELECT * FROM items WHERE name = :q").bindparams(q=q)
    return {"stmt": str(stmt), "paged": str(paged), "bound": str(bound)}


@api.post("/hooks")
async def hooks(url: str):
    async with httpx.AsyncClient() as client:
        await client.get("https://example.invalid")
    # ruleid: python-ssrf
    return httpx.post(url, json={})


@api.get("/go")
def go(target: str):
    # ruleid: python-open-redirect
    return RedirectResponse(target)


@api.get("/run")
def run(job: str):
    # ruleid: python-command-injection
    subprocess.Popen("run-job " + job, shell=True)


def lambda_handler(event, context):
    # ruleid: python-command-injection
    subprocess.call("convert " + event["queryStringParameters"]["file"], shell=True)
