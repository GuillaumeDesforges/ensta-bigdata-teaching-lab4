# Spark 3.2.1 - vulnerable to CVE-2022-33891
# spark.acls.enable=true + doAs injection = RCE
FROM eclipse-temurin:11-jre-focal

ENV SPARK_VERSION=3.2.1
ENV HADOOP_VERSION=3.2
ENV SPARK_HOME=/opt/spark
ENV PATH=$PATH:$SPARK_HOME/bin:$SPARK_HOME/sbin

RUN apt-get update && \
    apt-get install -y curl procps bash python3 && \
    rm -rf /var/lib/apt/lists/*

# Install Spark 3.2.1 (the vulnerable version) from local tarball
COPY spark-${SPARK_VERSION}-bin-hadoop${HADOOP_VERSION}.tgz /tmp/spark.tgz
RUN tar -xzf /tmp/spark.tgz -C /opt && \
    mv /opt/spark-${SPARK_VERSION}-bin-hadoop${HADOOP_VERSION} $SPARK_HOME && \
    rm /tmp/spark.tgz

# Copy entrypoint
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# Spark config with ACLs enabled (the vulnerable config)
RUN mkdir -p $SPARK_HOME/conf
COPY spark-defaults.conf $SPARK_HOME/conf/spark-defaults.conf

EXPOSE 7077 8080 8081 4040 6066

ENTRYPOINT ["/entrypoint.sh"]
