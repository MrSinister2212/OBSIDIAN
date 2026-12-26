"""Convenience launcher for the OBSIDIAN Quantum Cryptography Lab."""

import os
import uvicorn


def main() -> None:
    host = os.environ.get("QUANTUM_HOST", "127.0.0.1")
    port = int(os.environ.get("QUANTUM_PORT", "8000"))
    print(f"Starting OBSIDIAN Quantum Lab on http://{host}:{port}")
    uvicorn.run("backend.main:app", host=host, port=port, reload=True)


if __name__ == "__main__":
    main()
