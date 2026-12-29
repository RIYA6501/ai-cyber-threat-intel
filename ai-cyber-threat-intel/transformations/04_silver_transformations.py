"""Silver layer – Lakeflow Declarative Pipeline (LDP).

Three declarative materialized views built from the Bronze tables:
    silver_cisa_kev  <- bronze.cisa_kev_raw
    silver_nvd_cve   <- bronze.nvd_cve_raw
    silver_ioc       <- bronze.ioc_raw

No writes, saveAsTable or manual table creation: the pipeline owns the tables.
"""

from pyspark import pipelines as dp
from pyspark.sql import Window
from pyspark.sql import functions as F
from pyspark.sql.types import StringType

# ---------------------------------------------------------------------------
# 1. Configuration
# ---------------------------------------------------------------------------
CATALOG = "cyber_threat_intel"
BRONZE_SCHEMA = "bronze"
SILVER_SCHEMA = "silver"

BRONZE_CISA_KEV = f"{CATALOG}.{BRONZE_SCHEMA}.cisa_kev_raw"
BRONZE_NVD_CVE = f"{CATALOG}.{BRONZE_SCHEMA}.nvd_cve_raw"
BRONZE_IOC = f"{CATALOG}.{BRONZE_SCHEMA}.ioc_raw"

SILVER_CISA_KEV = f"{CATALOG}.{SILVER_SCHEMA}.silver_cisa_kev"
SILVER_NVD_CVE = f"{CATALOG}.{SILVER_SCHEMA}.silver_nvd_cve"
SILVER_IOC = f"{CATALOG}.{SILVER_SCHEMA}.silver_ioc"

CVE_ID_REGEX = r"^CVE-[0-9]{4}-[0-9]{4,}$"

# Numeric confidence (0-100) for the textual levels emitted by the IOC feeds.
CONFIDENCE_LEVELS = {"HIGH": 90, "MEDIUM": 60, "LOW": 30}


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------
def clean_string(column):
    """Trim a string column and turn empty strings into NULL."""
    trimmed = F.trim(column)
    return F.when(trimmed == "", F.lit(None).cast("string")).otherwise(trimmed)


def trim_string_columns(df, exclude=()):
    """Trim every string column of a DataFrame (empty strings become NULL)."""
    for field in df.schema.fields:
        if isinstance(field.dataType, StringType) and field.name not in exclude:
            df = df.withColumn(field.name, clean_string(F.col(field.name)))
    return df


def try_timestamp(name):
    """Parse a string column to a timestamp, returning NULL when it cannot be parsed."""
    return F.expr(f"try_to_timestamp(`{name}`)")


def try_date(name, fmt="yyyy-MM-dd"):
    """Parse a string column to a date, returning NULL when it cannot be parsed."""
    return F.expr(f"CAST(try_to_timestamp(`{name}`, '{fmt}') AS DATE)")


def keep_latest(df, partition_cols, order_cols):
    """Keep one row per key; order_cols are Column expressions, most preferred first."""
    window = Window.partitionBy(*partition_cols).orderBy(*order_cols)
    return (
        df.withColumn("_rn", F.row_number().over(window))
        .filter(F.col("_rn") == 1)
        .drop("_rn")
    )


# ---------------------------------------------------------------------------
# 2. silver_cisa_kev
# ---------------------------------------------------------------------------
@dp.materialized_view(
    name=SILVER_CISA_KEV,
    comment="Cleaned CISA Known Exploited Vulnerabilities, one row per CVE (latest catalog).",
)
@dp.expect_all_or_drop(
    {
        "valid_cve_id": f"cve_id RLIKE '{CVE_ID_REGEX}'",
        "vendor_project_not_null": "vendor_project IS NOT NULL",
        "product_not_null": "product IS NOT NULL",
        "date_added_not_null": "date_added IS NOT NULL",
    }
)
@dp.expect_all(
    {
        "vulnerability_name_not_null": "vulnerability_name IS NOT NULL",
        "due_date_not_before_date_added": "due_date IS NULL OR due_date >= date_added",
    }
)
def silver_cisa_kev():
    bronze = spark.read.table(BRONZE_CISA_KEV)

    cleaned = (
        trim_string_columns(bronze, exclude=("raw_payload",))
        .withColumn("cve_id", F.upper(F.col("cve_id")))
        .withColumn("date_added", try_date("date_added"))
        .withColumn("due_date", try_date("due_date"))
        .withColumn("catalog_date_released", try_timestamp("catalog_date_released"))
        .withColumn(
            "ransomware_campaign_use",
            F.coalesce(F.col("ransomware_campaign_use"), F.lit("Unknown")),
        )
        .withColumn(
            "cwes",
            F.filter(
                F.transform(
                    F.coalesce(F.col("cwes"), F.array().cast("array<string>")),
                    lambda cwe: F.upper(F.trim(cwe)),
                ),
                lambda cwe: cwe != "",
            ),
        )
        .filter(F.col("cve_id").isNotNull())
    )

    # Bronze keeps one row per (cve_id, catalog_version); retain the newest catalog.
    deduplicated = keep_latest(
        cleaned,
        ["cve_id"],
        [
            F.col("catalog_date_released").desc_nulls_last(),
            F.col("ingestion_timestamp").desc_nulls_last(),
        ],
    )

    return deduplicated.select(
        "cve_id",
        "vendor_project",
        "product",
        "vulnerability_name",
        "date_added",
        "short_description",
        "required_action",
        "due_date",
        "ransomware_campaign_use",
        "forensic_triage",
        "notes",
        "cwes",
        "catalog_version",
        "catalog_date_released",
        "source_name",
        "ingestion_run_id",
        "ingestion_timestamp",
    )


# ---------------------------------------------------------------------------
# 3. silver_nvd_cve
# ---------------------------------------------------------------------------
DESCRIPTIONS_SCHEMA = "ARRAY<STRUCT<lang: STRING, value: STRING>>"

CVSS_DATA = "cvssData: STRUCT<version: STRING, vectorString: STRING, baseScore: DOUBLE, baseSeverity: STRING>"
CVSS_DATA_V2 = "cvssData: STRUCT<version: STRING, vectorString: STRING, baseScore: DOUBLE>"
METRICS_SCHEMA = (
    "STRUCT<"
    f"cvssMetricV40: ARRAY<STRUCT<source: STRING, type: STRING, {CVSS_DATA}>>, "
    f"cvssMetricV31: ARRAY<STRUCT<source: STRING, type: STRING, {CVSS_DATA}>>, "
    f"cvssMetricV30: ARRAY<STRUCT<source: STRING, type: STRING, {CVSS_DATA}>>, "
    f"cvssMetricV2: ARRAY<STRUCT<source: STRING, type: STRING, baseSeverity: STRING, {CVSS_DATA_V2}>>"
    ">"
)

WEAKNESSES_SCHEMA = (
    "ARRAY<STRUCT<source: STRING, type: STRING, "
    "description: ARRAY<STRUCT<lang: STRING, value: STRING>>>>"
)
REFERENCES_SCHEMA = "ARRAY<STRUCT<url: STRING, source: STRING, tags: ARRAY<STRING>>>"
CONFIGURATIONS_SCHEMA = (
    "ARRAY<STRUCT<operator: STRING, negate: BOOLEAN, "
    "nodes: ARRAY<STRUCT<operator: STRING, negate: BOOLEAN, "
    "cpeMatch: ARRAY<STRUCT<vulnerable: BOOLEAN, criteria: STRING, matchCriteriaId: STRING>>>>>>"
)

VALID_SEVERITIES = "('NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')"


def best_cvss_metric(metrics, field, severity_in_cvss_data=True):
    """Pick the NVD 'Primary' metric (else the first) from one CVSS metric array."""
    candidates = metrics.getField(field)
    primary = F.filter(candidates, lambda m: m.getField("type") == "Primary")
    chosen = F.coalesce(F.get(primary, 0), F.get(candidates, 0))
    severity = (
        chosen.getField("cvssData").getField("baseSeverity")
        if severity_in_cvss_data
        else chosen.getField("baseSeverity")
    )
    return F.when(
        chosen.isNotNull(),
        F.struct(
            chosen.getField("cvssData").getField("version").alias("version"),
            chosen.getField("cvssData").getField("baseScore").alias("score"),
            severity.alias("severity"),
            chosen.getField("cvssData").getField("vectorString").alias("vector"),
        ),
    )


@dp.materialized_view(
    name=SILVER_NVD_CVE,
    comment="Parsed NVD CVE records, one row per CVE (latest last_modified).",
)
@dp.expect_all_or_drop(
    {
        "valid_cve_id": f"cve_id RLIKE '{CVE_ID_REGEX}'",
        "published_not_null": "published_ts IS NOT NULL",
        "last_modified_not_null": "last_modified_ts IS NOT NULL",
    }
)
@dp.expect_all(
    {
        "description_present": "description_en IS NOT NULL",
        "vuln_status_present": "vuln_status IS NOT NULL",
        "cvss_score_in_range": "cvss_score IS NULL OR cvss_score BETWEEN 0 AND 10",
        "cvss_severity_valid": f"cvss_severity IS NULL OR cvss_severity IN {VALID_SEVERITIES}",
        "modified_not_before_published": "last_modified_ts >= published_ts",
    }
)
def silver_nvd_cve():
    bronze = spark.read.table(BRONZE_NVD_CVE)

    parsed = (
        bronze.withColumn("cve_id", F.upper(clean_string(F.col("cve_id"))))
        .withColumn("descriptions", F.from_json("descriptions", DESCRIPTIONS_SCHEMA))
        .withColumn("metrics", F.from_json("metrics", METRICS_SCHEMA))
        .withColumn("weaknesses", F.from_json("weaknesses", WEAKNESSES_SCHEMA))
        .withColumn("references", F.from_json("references", REFERENCES_SCHEMA))
        .withColumn("configurations", F.from_json("configurations", CONFIGURATIONS_SCHEMA))
    )

    english = F.filter(F.col("descriptions"), lambda d: F.lower(d.getField("lang")) == "en")

    # Prefer the newest CVSS version available: v4.0 > v3.1 > v3.0 > v2.0.
    metrics = F.col("metrics")
    cvss = F.coalesce(
        best_cvss_metric(metrics, "cvssMetricV40"),
        best_cvss_metric(metrics, "cvssMetricV31"),
        best_cvss_metric(metrics, "cvssMetricV30"),
        best_cvss_metric(metrics, "cvssMetricV2", severity_in_cvss_data=False),
    )

    cwe_values = F.flatten(
        F.transform(
            F.col("weaknesses"),
            lambda w: F.transform(w.getField("description"), lambda d: d.getField("value")),
        )
    )

    affected_cpes = F.flatten(
        F.transform(
            F.col("configurations"),
            lambda cfg: F.flatten(
                F.transform(
                    cfg.getField("nodes"),
                    lambda node: F.transform(
                        F.filter(node.getField("cpeMatch"), lambda m: m.getField("vulnerable")),
                        lambda m: m.getField("criteria"),
                    ),
                )
            ),
        )
    )

    extracted = (
        parsed.withColumn("description_en", clean_string(F.get(english, 0).getField("value")))
        .withColumn("cvss", cvss)
        .withColumn("cvss_version", F.col("cvss.version"))
        .withColumn("cvss_score", F.col("cvss.score"))
        .withColumn("cvss_severity", F.upper(clean_string(F.col("cvss.severity"))))
        .withColumn("cvss_vector", F.col("cvss.vector"))
        .withColumn("published_ts", try_timestamp("published"))
        .withColumn("last_modified_ts", try_timestamp("last_modified"))
        .withColumn("vuln_status", clean_string(F.col("vuln_status")))
        .withColumn(
            "cwe_ids",
            F.array_distinct(F.filter(F.transform(cwe_values, lambda v: F.upper(F.trim(v))),
                                      lambda v: v.rlike(r"^CWE-\d+$"))),
        )
        .withColumn(
            "reference_urls",
            F.array_distinct(
                F.filter(
                    F.transform(F.col("references"), lambda r: F.trim(r.getField("url"))),
                    lambda u: u.isNotNull() & (u != ""),
                )
            ),
        )
        .withColumn(
            "affected_cpes",
            F.array_distinct(F.filter(affected_cpes, lambda c: c.isNotNull())),
        )
        .filter(F.col("cve_id").isNotNull())
    )

    deduplicated = keep_latest(
        extracted,
        ["cve_id"],
        [
            F.col("last_modified_ts").desc_nulls_last(),
            F.col("ingestion_timestamp").desc_nulls_last(),
        ],
    )

    return deduplicated.select(
        "cve_id",
        F.col("description_en"),
        F.col("cvss_version"),
        F.col("cvss_score"),
        F.col("cvss_severity"),
        F.col("cvss_vector"),
        F.col("published_ts"),
        F.col("last_modified_ts"),
        F.col("vuln_status"),
        F.col("cwe_ids"),
        F.col("reference_urls"),
        F.col("affected_cpes"),
        clean_string(F.col("source_identifier")).alias("source_identifier"),
        "source_name",
        "ingestion_run_id",
        "ingestion_timestamp",
    )


# ---------------------------------------------------------------------------
# 4. silver_ioc
# ---------------------------------------------------------------------------
IPV4_REGEX = r"^\d{1,3}(\.\d{1,3}){3}$"
IPV6_REGEX = r"^[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}$"
DOMAIN_REGEX = r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$"
URL_REGEX = r"^[a-z][a-z0-9+.-]*://\S+$"

IOC_TYPE_ALIASES = {
    "ip": "ipv4",
    "ip_address": "ipv4",
    "ip-address": "ipv4",
    "ipv4": "ipv4",
    "ipv6": "ipv6",
    "domain": "domain",
    "hostname": "domain",
    "fqdn": "domain",
    "url": "url",
    "uri": "url",
}
KNOWN_IOC_TYPES = "('ipv4', 'ipv6', 'domain', 'url')"


def normalize_ioc_type(column):
    lowered = F.lower(clean_string(column))
    mapping = F.create_map(*[F.lit(x) for kv in IOC_TYPE_ALIASES.items() for x in kv])
    return F.coalesce(F.element_at(mapping, lowered), lowered)


def normalize_ipv4(column):
    """Strip leading zeros from each octet (010.001.001.001 -> 10.1.1.1)."""
    octets = F.transform(F.split(column, r"\."), lambda o: o.cast("int").cast("string"))
    return F.when(column.rlike(IPV4_REGEX), F.concat_ws(".", octets)).otherwise(column)


def is_valid_ioc(value, ioc_type):
    ipv4_ok = value.rlike(IPV4_REGEX) & F.forall(
        F.split(value, r"\."), lambda o: o.cast("int") <= 255
    )
    return (
        F.when(ioc_type == "ipv4", ipv4_ok)
        .when(ioc_type == "ipv6", value.contains(":") & value.rlike(IPV6_REGEX))
        .when(ioc_type == "domain", (F.length(value) <= 253) & value.rlike(DOMAIN_REGEX))
        .when(ioc_type == "url", value.rlike("(?i)" + URL_REGEX))
        .otherwise(value.isNotNull())
    )


@dp.materialized_view(
    name=SILVER_IOC,
    comment="Normalized, validated and deduplicated IOCs from all threat feeds.",
)
@dp.expect_all_or_drop(
    {
        "ioc_value_not_null": "ioc_value IS NOT NULL",
        "ioc_type_not_null": "ioc_type IS NOT NULL",
        "source_name_not_null": "source_name IS NOT NULL",
        "confidence_in_range": "confidence IS NULL OR confidence BETWEEN 0 AND 100",
    }
)
@dp.expect_all(
    {
        "known_ioc_type": f"ioc_type IN {KNOWN_IOC_TYPES}",
        "first_seen_not_after_last_seen": "first_seen IS NULL OR last_seen IS NULL OR first_seen <= last_seen",
    }
)
def silver_ioc():
    bronze = spark.read.table(BRONZE_IOC)

    ioc_type = normalize_ioc_type(F.col("ioc_type"))
    raw_value = clean_string(F.col("ioc_value"))
    confidence_label = F.upper(clean_string(F.col("confidence")))
    level_map = F.create_map(
        *[F.lit(x) for kv in CONFIDENCE_LEVELS.items() for x in kv]
    )

    normalized = (
        bronze.withColumn("ioc_type", ioc_type)
        .withColumn(
            "ioc_value",
            F.when(F.col("ioc_type") == "domain", F.lower(F.regexp_replace(raw_value, r"\.$", "")))
            .when(F.col("ioc_type") == "ipv4", normalize_ipv4(raw_value))
            .when(F.col("ioc_type") == "ipv6", F.lower(raw_value))
            .otherwise(raw_value),
        )
        .withColumn("source_name", clean_string(F.col("source_name")))
        .withColumn("confidence_label", confidence_label)
        .withColumn(
            "confidence",
            F.round(
                F.coalesce(
                    F.element_at(level_map, confidence_label).cast("double"),
                    F.expr("try_cast(confidence_label AS DOUBLE)"),
                )
            ).cast("int"),
        )
        .withColumn("first_seen", F.expr("try_cast(first_seen AS TIMESTAMP)"))
        .withColumn("last_seen", F.expr("try_cast(last_seen AS TIMESTAMP)"))
        .withColumn("threat_type", clean_string(F.col("threat_type")))
        .withColumn("status", F.lower(clean_string(F.col("status"))))
        .withColumn("hostname", F.lower(clean_string(F.col("hostname"))))
        .withColumn("country", F.upper(clean_string(F.col("country"))))
        .withColumn("malware", clean_string(F.col("malware")))
        .filter(
            F.col("ioc_value").isNotNull()
            & F.col("ioc_type").isNotNull()
            & F.col("source_name").isNotNull()
            & is_valid_ioc(F.col("ioc_value"), F.col("ioc_type"))
        )
    )

    deduplicated = keep_latest(
        normalized,
        ["ioc_value", "ioc_type", "source_name"],
        [
            F.col("last_seen").desc_nulls_last(),
            F.col("feed_snapshot_timestamp").desc_nulls_last(),
            F.col("ingestion_timestamp").desc_nulls_last(),
        ],
    )

    return deduplicated.select(
        "ioc_value",
        "ioc_type",
        "threat_type",
        "confidence",
        "confidence_label",
        "first_seen",
        "last_seen",
        "port",
        "status",
        "hostname",
        "as_number",
        "as_name",
        "country",
        "malware",
        "source_name",
        "source_url",
        "feed_snapshot_timestamp",
        "ingestion_run_id",
        "ingestion_timestamp",
    )

# ---------------------------------------------------------------------------
# SCD Type 2 – IOC history
# ---------------------------------------------------------------------------

IOC_HISTORY = f"{CATALOG}.{SILVER_SCHEMA}.silver_ioc_history"

dp.create_streaming_table(
    name=IOC_HISTORY,
    comment="Historical IOC records maintained using SCD Type 2."
)

dp.create_auto_cdc_from_snapshot_flow(
    target = IOC_HISTORY,
    source = SILVER_IOC,
    keys = ["ioc_value", "ioc_type", "source_name"],
    stored_as_scd_type=2,
    track_history_column_list = [
        "threat_type",
        "confidence",
        "confidence_label",
        "first_seen",
        "last_seen",
        "port",
        "status",
        "hostname",
        "as_number",
        "as_name",
        "country",
        "malware",
        "source_url"
    ]
)

# ---------------------------------------------------------------------------
# 5. Validation – Silver vs Bronze reconciliation
# ---------------------------------------------------------------------------
VALIDATION_TARGETS = [
    (
        "cisa_kev",
        BRONZE_CISA_KEV,
        SILVER_CISA_KEV,
        ["cve_id"],
        "Bronze keeps one row per (cve_id, catalog_version); Silver keeps the latest "
        "catalog row per CVE. Rows with a malformed cve_id or null mandatory fields are dropped.",
    ),
    (
        "nvd_cve",
        BRONZE_NVD_CVE,
        SILVER_NVD_CVE,
        ["cve_id"],
        "Rows with a malformed cve_id or a missing/unparseable published or last_modified "
        "timestamp are dropped; repeated CVE rows collapse to the latest last_modified.",
    ),
    (
        "ioc",
        BRONZE_IOC,
        SILVER_IOC,
        ["ioc_value", "ioc_type", "source_name"],
        "Rows with null value/type/source, an invalid IPv4/IPv6/domain/URL value or an "
        "out-of-range confidence are dropped; values identical after normalization collapse.",
    ),
]


def dataset_reconciliation(dataset, bronze_table, silver_table, key_cols, exclusion_reason):
    bronze = spark.read.table(bronze_table).agg(F.count(F.lit(1)).alias("bronze_count"))
    silver = spark.read.table(silver_table).agg(
        F.count(F.lit(1)).alias("silver_count"),
        F.countDistinct(F.struct(*key_cols)).alias("distinct_keys"),
    )
    return bronze.crossJoin(silver).select(
        F.lit(dataset).alias("dataset"),
        "bronze_count",
        "silver_count",
        (F.col("bronze_count") - F.col("silver_count")).alias("excluded_rows"),
        (F.col("silver_count") - F.col("distinct_keys")).alias("duplicate_keys"),
        F.lit(exclusion_reason).alias("expected_exclusions"),
    )


@dp.materialized_view(
    name=f"{CATALOG}.{SILVER_SCHEMA}.silver_validation_summary",
    comment="Silver vs Bronze record counts and duplicate-key check, one row per Silver dataset.",
)
@dp.expect_all(
    {
        "silver_not_empty": "silver_count > 0",
        "no_duplicate_keys": "duplicate_keys = 0",
        "silver_not_exceeding_bronze": "silver_count <= bronze_count",
    }
)
def silver_validation_summary():
    reconciliations = [dataset_reconciliation(*target) for target in VALIDATION_TARGETS]
    result = reconciliations[0]
    for df in reconciliations[1:]:
        result = result.unionByName(df)
    return result.withColumn("validated_at", F.current_timestamp())
