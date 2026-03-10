# Lab 4: Big Data Security

## Setup

Start the intentionally vulnerable Hadoop/Spark cluster using Docker.

```bash
bash setup.sh
```

This builds and starts the following services:

| Service | URL |
|---|---|
| HDFS NameNode Web UI | http://localhost:9870 |
| WebHDFS REST API | http://localhost:9870/webhdfs/v1/ |
| YARN ResourceManager | http://localhost:8088 |
| Spark Master UI | http://localhost:8080 |
| Spark REST API | http://localhost:6066 |
| Spark Driver UI | http://localhost:4040 |

The cluster services use internal Docker hostnames for inter-service communication. Add them to `/etc/hosts` so HTTP redirects resolve correctly:

```bash
echo '127.0.0.1 namenode datanode resourcemanager nodemanager spark-master spark-worker' | sudo tee -a /etc/hosts
```

Verify the cluster is running:

```bash
curl http://localhost:9870/webhdfs/v1/?op=LISTSTATUS
curl http://localhost:8088/ws/v1/cluster/info
```

## Capture The Flag

This lab is a **penetration testing exercise** against a misconfigured Hadoop/Spark cluster. You play as a red team assessor with network access to the cluster. Your goal is to retrieve four flags by exploiting real-world misconfigurations and vulnerabilities.

Open `CHALLENGES.md` for the full challenge sheet.

### Challenge 1: The Open Warehouse (Easy - 100 pts)

Exploit unauthenticated HDFS access via the WebHDFS REST API to find and read a hidden file.

### Challenge 2: Remote Code Execution via YARN (Medium - 250 pts)

Use the unauthenticated YARN ResourceManager REST API to execute arbitrary commands on a cluster node.

### Challenge 3: Spark REST Submission (Medium - 250 pts)

Submit a Spark application through the unauthenticated REST API to achieve code execution.

### Challenge 4: CVE-2022-33891 (Hard - 500 pts)

Exploit a shell injection vulnerability in the Spark UI `doAs` parameter (CVSS 8.8).

### Bonus: Exfiltration Chaining (150 pts)

Chain the vulnerabilities above into a complete automated attack.

## Teardown

```bash
docker compose down -v
```
