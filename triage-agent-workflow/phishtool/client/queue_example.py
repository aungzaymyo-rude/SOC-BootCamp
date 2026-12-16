import asyncio
import base64
import json
import os
import uuid

from redis.asyncio import Redis


async def main() -> None:
    redis = Redis.from_url(os.getenv("REDIS_URL", "redis://redis:6379/0"), decode_responses=True)
    with open("/app/sample_test.eml", "rb") as sample_file:
        sample = sample_file.read()
    job_id = str(uuid.uuid4())
    payload = json.dumps({
        "kind": "eml",
        "content_base64": base64.b64encode(sample).decode("ascii"),
    })
    ttl = 86400
    async with redis.pipeline(transaction=True) as pipeline:
        pipeline.set(f"phish_job:{job_id}", payload, ex=ttl)
        pipeline.set(f"phish_result:{job_id}", json.dumps({"job_id": job_id, "status": "queued"}), ex=ttl)
        pipeline.rpush("phish_enrichment_queue", job_id)
        await pipeline.execute()
    print(f"Submitted {job_id}; polling phish_result:{job_id}")
    try:
        while True:
            result = await redis.get(f"phish_result:{job_id}")
            if result:
                status = json.loads(result)
                print(json.dumps(status, indent=2))
                if status.get("status") in {"completed", "failed"}:
                    break
            await asyncio.sleep(1)
    finally:
        await redis.aclose()


if __name__ == "__main__":
    asyncio.run(main())
