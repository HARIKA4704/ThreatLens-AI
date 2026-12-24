# Diagrams (Mermaid – render on GitHub or https://mermaid.live)

## System architecture
```mermaid
flowchart LR
  B[Browser] -->|HTTP + CSRF| F[Flask app]
  F --> A[auth] & M[main] & I[investigation] & AD[admin]
  I --> N[normalize_url]
  N --> FE[link features + letter patterns]
  FE --> ML[(model.joblib)]
  I --> H[heuristic indicators]
  I --> IN[intelligence: DNS / VirusTotal optional]
  ML & H & IN --> S[risk scoring]
  S --> DB[(SQLite locally / PostgreSQL in production)]
  DB --> D[Dashboard / History / Admin]
  DB --> P[ReportLab PDF]
```

## Investigation flowchart
```mermaid
flowchart TD
  S([Start]) --> L{Logged in?}
  L -- no --> LG[Login page]
  L -- yes --> U[Enter URL]
  U --> V{Valid http/https URL?}
  V -- no --> E[Show error, nothing saved]
  V -- yes --> X[Extract features - text only]
  X --> Y[ML probability]
  X --> Z[Heuristic indicators]
  Y & Z --> R[Overall score 0-100 + level]
  R --> SV[Save investigation + indicators]
  SV --> RS[Result page: explanation, actions]
  RS --> PDF[PDF / JSON export]
```

## ER diagram
```mermaid
erDiagram
  USERS ||--o{ INVESTIGATIONS : creates
  INVESTIGATIONS ||--o{ THREAT_INDICATORS : has
  USERS ||--o{ ACTIVITY_LOGS : triggers
  USERS { int id PK string username UK string email UK string password_hash string role bool is_active_account datetime created_at datetime last_login }
  INVESTIGATIONS { int id PK int user_id FK string normalized_url string domain string ml_label float ml_probability int heuristic_score int risk_score string risk_level text explanation datetime created_at }
  THREAT_INDICATORS { int id PK int investigation_id FK string name string category int severity string description }
  ACTIVITY_LOGS { int id PK int user_id FK string action string details string ip_address datetime created_at }
```
