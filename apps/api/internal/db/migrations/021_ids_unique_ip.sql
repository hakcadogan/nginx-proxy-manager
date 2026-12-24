-- REQ-IDS-009: aynı IP ban/allow/deny listesinde bir kez görünsün.
-- CrowdSec aynı IP için senaryo başına ayrı karar üretebilir; fazla satırlar birleştirilir.

WITH merged AS (
    SELECT kind,
           lower(ip_cidr) AS ip_key,
           string_agg(DISTINCT NULLIF(reason, ''), ', ' ORDER BY NULLIF(reason, '')) AS reasons
    FROM ip_policies
    GROUP BY kind, lower(ip_cidr)
),
ranked AS (
    SELECT id, kind, lower(ip_cidr) AS ip_key,
           ROW_NUMBER() OVER (
               PARTITION BY kind, lower(ip_cidr)
               ORDER BY CASE WHEN source = 'manual' THEN 0 ELSE 1 END,
                        expires_at DESC NULLS FIRST,
                        created_at DESC
           ) AS rn
    FROM ip_policies
)
UPDATE ip_policies p
SET reason = m.reasons,
    updated_at = now()
FROM ranked r
JOIN merged m ON m.kind = r.kind AND m.ip_key = r.ip_key
WHERE p.id = r.id
  AND r.rn = 1
  AND m.reasons IS NOT NULL
  AND p.reason IS DISTINCT FROM m.reasons;

DELETE FROM ip_policies p
USING (
    SELECT id,
           ROW_NUMBER() OVER (
               PARTITION BY kind, lower(ip_cidr)
               ORDER BY CASE WHEN source = 'manual' THEN 0 ELSE 1 END,
                        expires_at DESC NULLS FIRST,
                        created_at DESC
           ) AS rn
    FROM ip_policies
) ranked
WHERE p.id = ranked.id AND ranked.rn > 1;

CREATE UNIQUE INDEX IF NOT EXISTS idx_ip_policies_kind_ip
    ON ip_policies (kind, lower(ip_cidr));
