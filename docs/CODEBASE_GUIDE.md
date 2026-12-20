# Codebase Guide — ThreatGraph: Cyber Threat Intelligence (S03)

**Verification Status:** `IMPLEMENTED AND VERIFIED`

## 1. Directory & File Inventory
Total tracked source/config files (excluding `node_modules`, `.next`, `.git`, build caches): **24**

```text
.env
.env.example
.gitignore
CHANGELOG.md
PROJECT_STATUS.md
README.md
TESTING.md
docker-compose.host.yml
docker-compose.yml
backend/requirements.txt
backend/app/__init__.py
backend/app/db.py
backend/app/graph_engine.py
backend/app/main.py
backend/tests/test_threatgraph.py
frontend/index.html
frontend/package-lock.json
frontend/package.json
frontend/playwright.config.ts
frontend/tsconfig.json
frontend/vite.config.ts
frontend/e2e/threatgraph.spec.ts
frontend/src/App.tsx
frontend/src/main.tsx
```

## 2. Entry Points & Key Files
- **Frontend entry/pages:**
- `frontend/src/App.tsx`
- **Test suites:**
- `backend/tests/test_threatgraph.py`
- `frontend/e2e/threatgraph.spec.ts`

## 3. Dependency Management
- **Backend packages:** fastapi, httpx, networkx, psycopg[binary], pydantic, pytest, sqlalchemy, uvicorn[standard]
- **Frontend packages:** @playwright/test, @types/react, @types/react-dom, @vitejs/plugin-react, react, react-dom, typescript, vite
