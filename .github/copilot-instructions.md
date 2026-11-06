# Project Context: L2 Digital Account Closure Suite
⁠
## System Scope & Delivery Model
- Standalone local web application running strictly on `http://127.0.0.1:8000`.
- Backend: Python 3.10+ (FastAPI + Uvicorn + HTTPX).
- Frontend: Single-Page Application (SPA) served directly by FastAPI (`templates/index.html`, `static/app.js`).
- Styling: Tailwind CSS via CDN. Zero Node.js, zero build tools.
- Real-time Console: Server-Sent Events (SSE) via `/api/v1/stream`.
⁠
## Core Architectural Invariants
1. Configuration Before Execution:
   - Do NOT hardcode API URLs, tokens, or credentials.
   - The application must provide a settings configuration interface where each L2 team member enters their own API endpoints, authentication keys/headers, and parameters.
   - If configuration is missing or incomplete, the UI must prompt the user to configure their settings before allowing searches.
2. Non-blocking Partial Failures:
   - Deletions across the 3 systems execute independently.
   - If one system fails, the others must proceed. Never abort remaining deletions. Flag the failed system clearly for manual intervention.
3. Heterogeneous Verification:
   - System 1: Verify HTTP 404 Not Found.
   - System 2: Verify Empty JSON Payload (`[]` or `{}`).
   - System 3: Verify XML response body confirms removal/not found.
4. Absolute "Wrap Up" Purge:
   - The "Wrap Up" action must wipe all in-memory variables, cached responses, search fields, and console buffers on both backend and frontend so no customer data leaks into subsequent runs.
5. Live Console:
   - Right-hand console pane displaying live timestamps, HTTP verbs, target endpoints, response statuses, and latencies.
⁠
## Implementation Standards
- No mock servers, no fake data, and no placeholder comments (`# TODO`).
- Use `httpx.AsyncClient` for all outbound requests.
- Use `defusedxml` for secure XML parsing.
- Provide cross-platform launch scripts: `start.bat` for Windows and `start.sh` for macOS.
- Ensure all sensitive information is handled securely and never logged in plaintext.
- Follow PEP 8 for Python code style and maintain consistent formatting across the project.
- Write comprehensive unit and integration tests for all critical functionality.
- Document all API interactions and configuration requirements clearly within the code and README.