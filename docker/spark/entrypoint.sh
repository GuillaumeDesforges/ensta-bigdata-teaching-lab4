#!/bin/bash
set -e

mkdir -p /tmp/spark-events /opt/datacorp

# Write CTF flags from environment variables
[ -n "$CTF_FLAG3" ] && printf '%s\n' "$CTF_FLAG3" > /opt/datacorp/flag3.txt
[ -n "$CTF_FLAG4" ] && printf '%s\n' "$CTF_FLAG4" > /opt/datacorp/flag4.txt

# Apply env-based spark conf overrides
if [ -n "$SPARK_CONF_spark_acls_enable" ]; then
  echo "spark.acls.enable $SPARK_CONF_spark_acls_enable" >> $SPARK_HOME/conf/spark-defaults.conf
fi
if [ -n "$SPARK_CONF_spark_admin_acls" ]; then
  echo "spark.admin.acls $SPARK_CONF_spark_admin_acls" >> $SPARK_HOME/conf/spark-defaults.conf
fi

case "$SPARK_MODE" in
  master)
    echo "[*] Starting Spark Master (REST enabled on :6066)"
    $SPARK_HOME/sbin/start-master.sh
    tail -f $SPARK_HOME/logs/*.out
    ;;
  worker)
    echo "[*] Starting Spark Worker -> $SPARK_MASTER_URL"
    # Start a long-lived Spark application to expose the Driver UI (port 4040)
    # This is what makes CVE-2022-33891 exploitable in this lab
    $SPARK_HOME/bin/spark-submit \
      --master $SPARK_MASTER_URL \
      --class org.apache.spark.examples.SparkPi \
      --conf spark.acls.enable=true \
      --conf spark.admin.acls=admin \
      --conf spark.driver.memory=512m \
      --conf spark.executor.memory=512m \
      --conf spark.cores.max=2 \
      --conf "spark.driver.extraJavaOptions=-Dspark.ui.port=4040" \
      local://$SPARK_HOME/examples/jars/spark-examples_2.12-${SPARK_VERSION}.jar \
      1000000 &
    $SPARK_HOME/sbin/start-worker.sh $SPARK_MASTER_URL
    tail -f $SPARK_HOME/logs/*.out
    ;;
  *)
    exec "$@"
    ;;
esac
