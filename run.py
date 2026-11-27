import sys
import os
import asyncio
import signal
import uvicorn

# Add workspace directory to python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

async def run_servers():
    print("================================================================================")
    print("  LAUNCHING VERITASGATE ENVIRONMENT")
    print("  • Upstream Mock Service  : http://127.0.0.1:9000")
    print("  • VeritasGate PEP/PDP    : http://127.0.0.1:8000")
    print("  • Admin Governance Console: http://127.0.0.1:8000/dashboard")
    print("================================================================================\n")

    gateway_host = os.getenv("GATEWAY_HOST", "0.0.0.0")
    gateway_port = int(os.getenv("GATEWAY_PORT", "8000"))
    upstream_host = os.getenv("UPSTREAM_HOST", "0.0.0.0")
    upstream_port = int(os.getenv("UPSTREAM_PORT", "9000"))

    upstream_config = uvicorn.Config(
        "upstream.mock_service:app",
        host=upstream_host,
        port=upstream_port,
        log_level="warning",
        access_log=False,
    )
    gateway_config = uvicorn.Config(
        "gateway.main:app",
        host=gateway_host,
        port=gateway_port,
        log_level="info",
        access_log=False,
    )

    upstream_server = uvicorn.Server(upstream_config)
    gateway_server = uvicorn.Server(gateway_config)

    # Run both servers concurrently
    try:
        await asyncio.gather(
            upstream_server.serve(),
            gateway_server.serve(),
        )
    except (asyncio.CancelledError, KeyboardInterrupt):
        print("\n[VERITASGATE] Shutting down services gracefully...")

def main():
    try:
        asyncio.run(run_servers())
    except KeyboardInterrupt:
        print("\n[VERITASGATE] Services stopped.")

if __name__ == "__main__":
    main()
