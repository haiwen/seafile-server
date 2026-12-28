#!/usr/bin/env python3
"""Add indexes and collations the shipped SQL forgot. Safe to run on every start.

FileHistory is created from seafevents' mysql.sql, which has no index on
repo_id_path_md5 even though the model declares one. Clients look up file
history by that column constantly, so without it MariaDB walks the timestamp
index and saturates the CPU once the table grows.

The default collation ignores case, so sharing /docs reused the share of /Docs
and exposed the wrong folder. Paths must compare byte for byte.
"""
import logging
import os
import sys

import pymysql

log = logging.getLogger("ensure_indexes")

# (table, index name, columns). Skipped when any index already starts with columns[0].
INDEXES = [
    ("FileHistory", "ix_FileHistory_repo_path_ts", ("repo_id_path_md5", "timestamp")),
    # Both the batched history query and Seahub check primary avatars by email.
    ("avatar_avatar", "ix_avatar_email_primary", ("emailuser", "primary")),
]

# (environment variable and default of the database, table). Each has a column named path.
PATHS = [
    ("SEAFILE_MYSQL_DB_SEAFILE_DB_NAME", "seafile_db", "VirtualRepo"),
    ("SEAFILE_MYSQL_DB_SEAHUB_DB_NAME", "seahub_db", "share_fileshare"),
    ("SEAFILE_MYSQL_DB_SEAHUB_DB_NAME", "seahub_db", "share_uploadlinkshare"),
]


def main():
    logging.basicConfig(level=logging.INFO, format="[%(asctime)s] ensure_indexes: %(message)s")
    db = os.getenv("SEAFILE_MYSQL_DB_SEAHUB_DB_NAME", "seahub_db")
    conn = pymysql.connect(host=os.getenv("SEAFILE_MYSQL_DB_HOST", "db"),
                           port=int(os.getenv("SEAFILE_MYSQL_DB_PORT", "3306")),
                           user=os.getenv("SEAFILE_MYSQL_DB_USER", "seafile"),
                           password=os.getenv("SEAFILE_MYSQL_DB_PASSWORD", ""), database=db)
    with conn, conn.cursor() as cur:
        for table, name, cols in INDEXES:
            cur.execute("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s",
                        (db, table))
            if not cur.fetchone()[0]:
                log.info("%s.%s not created yet, skipping", db, table)
                continue
            cur.execute("SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=%s "
                        "AND TABLE_NAME=%s AND COLUMN_NAME=%s AND SEQ_IN_INDEX=1", (db, table, cols[0]))
            if cur.fetchone()[0]:
                log.info("%s already has an index on %s", table, cols[0])
                continue
            log.info("adding %s on %s(%s)", name, table, ", ".join(cols))
            cur.execute(f"ALTER TABLE `{table}` ADD INDEX `{name}` ({', '.join(f'`{c}`' for c in cols)}), "
                        "ALGORITHM=INPLACE, LOCK=NONE")
        for env, default, table in PATHS:
            schema = os.getenv(env, default)
            cur.execute("SELECT COLUMN_TYPE, IS_NULLABLE, COLLATION_NAME FROM information_schema.COLUMNS "
                        "WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s AND COLUMN_NAME='path'", (schema, table))
            column = cur.fetchone()
            if not column or column[2] == "utf8mb4_bin":
                continue
            log.info("comparing %s.path byte for byte", table)
            cur.execute(f"ALTER TABLE `{schema}`.`{table}` MODIFY `path` {column[0]} CHARACTER SET utf8mb4 "
                        f"COLLATE utf8mb4_bin {'NULL' if column[1] == 'YES' else 'NOT NULL'}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        log.exception("failed, the server keeps running without the missing indexes")
        sys.exit(1)
