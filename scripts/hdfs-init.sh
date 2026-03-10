#!/bin/bash
# Populates HDFS with realistic-looking sensitive data and CTF flags

echo "[*] Waiting for HDFS to be ready..."
sleep 10

HDFS_URL="http://namenode:50070"

# Helper: create a file in HDFS via WebHDFS
function hdfs_put() {
  local src=$1
  local dst=$2
  local user=${3:-hdfs}

  # Step 1: initiate CREATE, get redirect URL
  REDIRECT=$(curl -s -o /dev/null -w "%{redirect_url}" \
    -X PUT "$HDFS_URL/webhdfs/v1${dst}?op=CREATE&user.name=${user}&overwrite=true")

  if [ -z "$REDIRECT" ]; then
    # Try direct PUT to datanode (some versions don't redirect)
    curl -s -X PUT -T "$src" \
      "$HDFS_URL/webhdfs/v1${dst}?op=CREATE&user.name=${user}&overwrite=true"
  else
    curl -s -X PUT -T "$src" "$REDIRECT"
  fi
  echo "[+] Uploaded $src -> hdfs://$dst"
}

function hdfs_mkdir() {
  curl -s -X PUT \
    "$HDFS_URL/webhdfs/v1$1?op=MKDIRS&user.name=hdfs" > /dev/null
  echo "[+] Created directory hdfs://$1"
}

# Create directory structure
hdfs_mkdir /user
hdfs_mkdir /user/hdfs
hdfs_mkdir /user/alice
hdfs_mkdir /user/bob
hdfs_mkdir /data
hdfs_mkdir /data/hr
hdfs_mkdir /data/finance
hdfs_mkdir /data/engineering
hdfs_mkdir /data/internal
hdfs_mkdir /tmp

# -----------------------------------------------------------------------
# FLAG 1 - hidden in /data/internal/credentials.txt
# Students must discover and read it via WebHDFS without authentication
# -----------------------------------------------------------------------
cat > /tmp/flag_file.txt << 'EOF'
# DataCorp Internal Credentials Store
# Last updated: 2024-01-15 by sysadmin@datacorp.local
# DO NOT DISTRIBUTE

database.host=postgres-prod.datacorp.local
database.user=datacorp_prod
database.password=S3cur3P@ssw0rd!

ldap.server=ldap://ad.datacorp.local
ldap.bind.dn=CN=svc-hadoop,OU=ServiceAccounts,DC=datacorp,DC=local
ldap.bind.password=Hadoop$vc2024!

aws.access.key.id=AKIAIOSFODNN7EXAMPLE
aws.secret.access.key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

# CTF FLAG:
flag=FLAG{webhdfs_no_auth_is_wild_west_8f3a2c1d}
EOF
hdfs_put /tmp/flag_file.txt /data/internal/credentials.txt hdfs

# -----------------------------------------------------------------------
# Realistic decoy data - makes reconnaissance actually interesting
# -----------------------------------------------------------------------
cat > /tmp/employees.csv << 'EOF'
employee_id,name,email,department,salary,ssn
1001,Alice Martin,alice.martin@datacorp.local,Engineering,95000,123-45-6789
1002,Bob Chen,bob.chen@datacorp.local,Finance,85000,234-56-7890
1003,Carol Smith,carol.smith@datacorp.local,HR,75000,345-67-8901
1004,David Kumar,david.kumar@datacorp.local,Engineering,105000,456-78-9012
1005,Eva Brown,eva.brown@datacorp.local,Executive,185000,567-89-0123
EOF
hdfs_put /tmp/employees.csv /data/hr/employees.csv hdfs

cat > /tmp/transactions.csv << 'EOF'
txn_id,date,amount,account_from,account_to,status
TXN001,2024-01-10,1250000.00,ACC-CORP-001,ACC-VENDOR-247,COMPLETED
TXN002,2024-01-11,87500.00,ACC-CORP-001,ACC-PAYROLL,COMPLETED
TXN003,2024-01-12,2100000.00,ACC-CORP-002,ACC-INVEST-003,PENDING
TXN004,2024-01-13,450000.00,ACC-CORP-001,ACC-VENDOR-108,COMPLETED
EOF
hdfs_put /tmp/transactions.csv /data/finance/q1_transactions.csv hdfs

cat > /tmp/readme.txt << 'EOF'
DataCorp Hadoop Cluster - Production
=====================================
Cluster version: 2.7.4
Authentication: SIMPLE (Kerberos migration planned for Q3 2024)
Contact: hadoop-ops@datacorp.local

Directories:
  /data/hr          - HR records (RESTRICTED)
  /data/finance     - Financial data (HIGHLY RESTRICTED)
  /data/engineering - Codebase snapshots
  /data/internal    - Internal configs and credentials
  /tmp              - Temporary working directory
EOF
hdfs_put /tmp/readme.txt /README.txt hdfs

echo ""
echo "[*] HDFS initialization complete."
echo "[*] Flag 1 is at hdfs:///data/internal/credentials.txt"
echo ""
# List what we've created
curl -s "$HDFS_URL/webhdfs/v1/?op=LISTSTATUS"
