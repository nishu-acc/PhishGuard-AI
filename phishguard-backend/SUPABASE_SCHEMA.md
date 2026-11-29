# PhishGuard AI — Supabase SQL Schema

## Run this in your Supabase SQL Editor

```sql
CREATE TABLE scans (
  id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  scan_type TEXT NOT NULL,
  input_text TEXT,
  input_preview TEXT,
  risk_score INTEGER,
  risk_level TEXT,
  flags_count INTEGER,
  ai_verdict TEXT,
  sklearn_prob FLOAT,
  transformer_prob FLOAT,
  flags_triggered JSONB,
  psychological_triggers JSONB,
  impersonated_brands JSONB,
  header_analysis JSONB,
  url_analysis JSONB,
  full_result JSONB
);

CREATE INDEX idx_created ON scans(created_at DESC);
CREATE INDEX idx_risk ON scans(risk_level);
```
