#!/bin/bash
# =============================================================================
# Big Data Security CTF - Setup Script
# =============================================================================

set -e

echo "======================================================"
echo "  Big Data Security CTF - Lab Setup"
echo "======================================================"
echo ""

# Check prerequisites
command -v docker >/dev/null 2>&1 || { echo "ERROR: docker not found"; exit 1; }
command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 || \
  { echo "ERROR: docker compose not found"; exit 1; }

SPARK_TGZ="docker/spark/spark-3.2.1-bin-hadoop3.2.tgz"
if [ ! -f "$SPARK_TGZ" ]; then
  echo "[0/4] Downloading Spark 3.2.1 (~230 MB)..."
  curl -fSL -o "$SPARK_TGZ" \
    "https://archive.apache.org/dist/spark/spark-3.2.1/spark-3.2.1-bin-hadoop3.2.tgz"
fi

echo "[1/4] Building Spark images (vulnerable 3.2.1)..."
docker compose build spark-master spark-worker

echo ""
echo "[2/4] Starting cluster services..."
docker compose up -d namenode datanode resourcemanager nodemanager spark-master spark-worker

echo ""
echo "[3/4] Waiting for HDFS to initialize (30s)..."
sleep 30

echo ""
echo "[4/4] Populating HDFS with data and flags..."
docker compose run --rm hdfs-init

echo ""
echo "======================================================"
echo "  CLUSTER IS READY"
echo "======================================================"
echo ""
echo "  Service URLs (from your machine):"
echo ""
echo "  HDFS NameNode Web UI:       http://localhost:9870"
echo "  HDFS WebHDFS REST API:      http://localhost:9870/webhdfs/v1/"
echo "  YARN ResourceManager UI:    http://localhost:8088"        
echo "  YARN REST API:              http://localhost:8088/ws/v1/cluster"
echo "  Spark Master UI:            http://localhost:8080"
echo "  Spark Driver UI (CVE):      http://localhost:4040"
echo "  Spark REST API:             http://localhost:6066"
echo ""
echo "  Quick verification:"
echo "    curl http://localhost:9870/webhdfs/v1/?op=LISTSTATUS"
echo "    curl http://localhost:8088/ws/v1/cluster/info"
echo ""
echo "  To stop: docker compose down -v"
echo "======================================================"
