from pyspark import pipelines as dp
from pyspark.sql import Window
from pyspark.sql import functions as F
from pyspark.sql.types import StringType

# ---------------------------------------------------------------------------
# 1. Configuration
# ---------------------------------------------------------------------------

CATALOG = "cyber_threat_intel"
GOLD_SCHEMA = "gold"
SILVER_SCHEMA = "silver"

SILVER_CISA_KEV = f"{CATALOG}.{SILVER_SCHEMA}.silver_cisa_kev"
SILVER_NVD_CVE = f"{CATALOG}.{SILVER_SCHEMA}.silver_nvd_cve"
SILVER_IOC = f"{CATALOG}.{SILVER_SCHEMA}.silver_ioc"
SILVER_IOC_HISTORY = f"{CATALOG}.{SILVER_SCHEMA}.silver_ioc_history"

IOC_KEY_COLUMNS = ["ioc_value", "ioc_type", "source_name"]

# Feodo reports "online"/"offline"; silver_ioc lowercases status.
ACTIVE_IOC_STATUSES = ["active", "online"]
GOLD_VULNERABILITY = f"{CATALOG}.{GOLD_SCHEMA}.gold_vulnerability_intelligence"
GOLD_THREAT = f"{CATALOG}.{GOLD_SCHEMA}.gold_threat_intelligence"
GOLD_OVERVIEW = f"{CATALOG}.{GOLD_SCHEMA}.gold_security_overview"

# silver_ioc.confidence is 0-100 (HIGH=90, MEDIUM=60, LOW=30).
HIGH_CONFIDENCE_THRESHOLD = 80

# ---------------------------------------------------------------------------
# 2. gold_vulnerability_intelligence
# ---------------------------------------------------------------------------
@dp.materialized_view(
    name = GOLD_VULNERABILITY,
    comment = "Unified vulnerability intelligence enriched with CISA KEV status and risk scoring."
)

def gold_vulnerability_intelligence():

    nvd = spark.read.table(SILVER_NVD_CVE).alias("n")
    kev = spark.read.table(SILVER_CISA_KEV).alias("k")

    join_df = nvd.join(kev, nvd.cve_id == kev.cve_id, "full_outer")

    # Identify KEV and ransomware status.
    enriched_df = (
        join_df
        .withColumn(
            "is_kev",
            F.col("k.cve_id").isNotNull()
        )
        .withColumn(
            "is_ransomware_associated",
            F.upper(F.coalesce(F.col("k.ransomware_campaign_use"), F.lit("UNKNOWN")))
             .isin("KNOWN")
        )
    )

    # CVSS-based scoring.
    cvss_points = (
        F.when(F.col("n.cvss_score") >= 9.0, 40)
         .when(F.col("n.cvss_score") >= 7.0, 30)
         .when(F.col("n.cvss_score") >= 4.0, 20)
         .when(F.col("n.cvss_score").isNotNull(), 10)
         .otherwise(0)
    )

    # Add KEV and ransomware risk points.
    scored = enriched_df.withColumn(
        "risk_score",
        (
            cvss_points
            + F.when(F.col("is_kev"), 40).otherwise(0)
            + F.when(F.col("is_ransomware_associated"), 20).otherwise(0)
        )
    )

    # Assign risk classification.
    classified = scored.withColumn(
        "risk_level",
        F.when(F.col("risk_score") >= 80, "CRITICAL")
         .when(F.col("risk_score") >= 60, "HIGH")
         .when(F.col("risk_score") >= 30, "MEDIUM")
         .otherwise("LOW")
    )

    return classified.select(
        F.coalesce(F.col("n.cve_id"),F.col("k.cve_id")).alias("cve_id"),
        F.col("n.description_en").alias("description"),
        F.col("n.cvss_version").alias("cvss_version"),
        F.col("n.cvss_score").alias("cvss_score"),
        F.col("n.cvss_severity").alias("cvss_severity"),
        F.col("n.published_ts").alias("published_ts"),
        F.col("n.last_modified_ts").alias("last_modified_ts"),
        F.col("n.vuln_status").alias("vuln_status"),
        F.col("n.cwe_ids").alias("cwe_ids"),
        F.col("n.reference_urls").alias("reference_urls"),
        F.col("n.affected_cpes").alias("affected_cpes"),

        F.col("is_kev"),
        F.col("k.vendor_project").alias("vendor_project"),
        F.col("k.product").alias("product"),
        F.col("k.vulnerability_name").alias("vulnerability_name"),
        F.col("k.date_added").alias("kev_date_added"),
        F.col("k.due_date").alias("remediation_due_date"),
        F.col("k.required_action").alias("required_action"),
        F.col("k.ransomware_campaign_use").alias("ransomware_campaign_use"),
        F.col("is_ransomware_associated"),

        F.col("risk_score"),
        F.col("risk_level")
    )

# ---------------------------------------------------------------------------
# 3. gold_threat_intelligence
# ---------------------------------------------------------------------------
@dp.materialized_view(
    name = GOLD_THREAT,
    comment = "IOC aggregates by type, threat type, source and malware with confidence and recency."
)
@dp.expect_all(
    {
        "total_indicators_positive": "total_indicators > 0",
        "avg_confidence_in_range": "avg_confidence IS NULL OR avg_confidence BETWEEN 0 AND 100",
        "high_confidence_not_exceeding_total": "high_confidence_indicators <= total_indicators",
    }
)
def gold_threat_intelligence():

    ioc = (
        spark.read.table(SILVER_IOC)
        .withColumn("threat_type", F.coalesce(F.col("threat_type"), F.lit("UNKNOWN")))
        .withColumn("malware", F.coalesce(F.col("malware"), F.lit("UNKNOWN")))
    )

    return (
        ioc.groupBy("ioc_type", "threat_type", "source_name", "malware")
        .agg(
            F.count(F.lit(1)).alias("total_indicators"),
            F.round(F.avg("confidence"), 2).alias("avg_confidence"),
            F.sum(
                F.when(F.col("confidence") >= HIGH_CONFIDENCE_THRESHOLD, 1).otherwise(0)
            ).alias("high_confidence_indicators"),
            F.min("first_seen").alias("first_seen"),
            F.max("last_seen").alias("last_seen"),
        )
        .withColumn(
            "has_high_confidence_indicators",
            F.col("high_confidence_indicators") > 0,
        )
    )


# ---------------------------------------------------------------------------
# 4. gold_security_overview
# ---------------------------------------------------------------------------
@dp.materialized_view(
    name = GOLD_OVERVIEW,
    comment = "Single-row security summary across CVEs, CISA KEV and IOC data."
)
@dp.expect_all(
    {
        "total_cves_non_negative": "total_cves >= 0",
        "ioc_type_counts_sum_to_total": "aggregate(map_values(ioc_counts_by_type), 0L, (acc, x) -> acc + x) = total_iocs",
        "active_iocs_not_exceeding_total": "active_iocs <= total_iocs",
        "changed_iocs_not_exceeding_versions": "changed_iocs <= historical_ioc_versions",
        "history_not_smaller_than_current": "historical_ioc_versions >= total_iocs",
    }
)
def gold_security_overview():

    nvd = spark.read.table(SILVER_NVD_CVE)
    kev = spark.read.table(SILVER_CISA_KEV)
    ioc = spark.read.table(SILVER_IOC)

    cve_stats = nvd.agg(
        F.count(F.lit(1)).alias("total_cves"),
        F.sum(F.when(F.col("cvss_severity") == "CRITICAL", 1).otherwise(0)).alias("critical_cvss_vulnerabilities"),
        F.sum(F.when(F.col("cvss_severity") == "HIGH", 1).otherwise(0)).alias("high_cvss_vulnerabilities"),
    )

    kev_stats = kev.agg(
        F.count(F.lit(1)).alias("total_kev_vulnerabilities"),
        F.sum(
            F.when(F.upper(F.col("ransomware_campaign_use")) == "KNOWN", 1).otherwise(0)
        ).alias("ransomware_associated_vulnerabilities"),
    )

    # Current state: silver_ioc only.
    ioc_stats = ioc.agg(
        F.countDistinct(F.struct(*IOC_KEY_COLUMNS)).alias("total_iocs"),
        F.sum(
            F.when(F.col("status").isin(ACTIVE_IOC_STATUSES), 1).otherwise(0)
        ).alias("active_iocs"),
        F.sum(
            F.when(F.col("confidence") >= HIGH_CONFIDENCE_THRESHOLD, 1).otherwise(0)
        ).alias("high_confidence_iocs"),
    )

    # History: silver_ioc_history only, aggregated to one row before joining.
    ioc_history = spark.read.table(SILVER_IOC_HISTORY)

    history_versions = ioc_history.agg(
        F.count(F.lit(1)).alias("historical_ioc_versions")
    )

    changed = (
        ioc_history.groupBy(*IOC_KEY_COLUMNS)
        .agg(F.count(F.lit(1)).alias("versions"))
        .agg(
            F.sum(F.when(F.col("versions") > 1, 1).otherwise(0)).alias("changed_iocs")
        )
    )

    ioc_history_stats = history_versions.crossJoin(changed).select(
        "historical_ioc_versions",
        F.coalesce(F.col("changed_iocs"), F.lit(0)).alias("changed_iocs"),
    )

    ioc_by_type = (
        ioc.groupBy("ioc_type").count()
        .agg(F.map_from_entries(F.collect_list(F.struct("ioc_type", "count"))).alias("ioc_counts_by_type"))
    )

    threat_distribution = (
        ioc.withColumn("threat_type", F.coalesce(F.col("threat_type"), F.lit("UNKNOWN")))
        .groupBy("threat_type").count()
        .agg(F.map_from_entries(F.collect_list(F.struct("threat_type", "count"))).alias("threat_distribution"))
    )

    return (
        cve_stats
        .crossJoin(kev_stats)
        .crossJoin(ioc_stats)
        .crossJoin(ioc_history_stats)
        .crossJoin(ioc_by_type)
        .crossJoin(threat_distribution)
        .withColumn("generated_at", F.current_timestamp())
    )
