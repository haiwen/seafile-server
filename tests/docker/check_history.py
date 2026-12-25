"""Check Hono vs Seahub on the same disposable DB, including pagination and query counts."""

import json
import statistics
import sys
import time
import urllib.error
import urllib.request
import uuid

from native_server import Server, sh, teardown, wait_until  # noqa: E402

run = uuid.uuid4().hex[:10]
server = Server(
    sys.argv[1],
    run,
    "container",
    {
        "GUNICORN_CMD_ARGS": "--workers 1",
        "ENABLE_GO_FILESERVER": "true",
        "SEAFILE_GO_FS_CACHE_MAX_MB": "64",
    },
)


def sql(statement):
    return sh(
        "docker",
        "exec",
        server.name + "-db",
        "sh",
        "-c",
        'exec mariadb -uroot -p"$MYSQL_ROOT_PASSWORD" -NB seahub_db -e "$1"',
        "sh",
        statement,
    )


def get(page=1, auth=True):
    request = urllib.request.Request(server.url + path + f"&page={page}")
    if auth:
        request.add_header("Authorization", "Token " + server.token)
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.headers.get("X-Seafile-History"), json.load(response)


def measure(expected):
    result = {}
    for page in (1, 2, 100):
        backend, result[page] = get(page)
        assert backend == expected, (backend, expected)
    assert len(result[1]["data"]) == 20 and result[100]["data"] == []
    assert result[1]["total_count"] == result[100]["total_count"]
    try:
        get(auth=False)
    except urllib.error.HTTPError as error:
        assert error.code in (401, 403) and not error.headers.get("X-Seafile-History")
    else:
        raise AssertionError("anonymous history request succeeded")
    # Count reads only in this disposable DB. Never emit logged queries or token values.
    sql(
        "SET GLOBAL log_output='TABLE'; TRUNCATE mysql.general_log; SET GLOBAL general_log=ON"
    )
    try:
        get()
    finally:
        sql("SET GLOBAL general_log=OFF")
    reads = sql("""SELECT COUNT(*) FROM mysql.general_log WHERE command_type IN ('Execute','Query')
      AND TRIM(argument) REGEXP '^(SELECT|WITH)' AND argument REGEXP 'FileHistory|profile_profile|avatar_avatar'""")
    timings = []
    for _ in range(40):
        start = time.monotonic()
        assert get() == (expected, result[1])
        timings.append((time.monotonic() - start) * 1000)
    print(
        expected or "seahub",
        "history/profile/avatar reads",
        reads,
        "median_ms",
        round(statistics.median(timings), 2),
        "p95_ms",
        round(sorted(timings)[37], 2),
    )
    if expected:
        assert int(reads) == 1, reads
    return result


try:
    server.start()
    repo = server.api("POST", "/api2/repos/", b"name=history")["repo_id"]
    server.upload(repo, "sample", b"history")
    wait_until(
        "avatar index",
        lambda: sql("""SELECT COUNT(*) FROM information_schema.STATISTICS
      WHERE table_schema='seahub_db' AND table_name='avatar_avatar'
      AND index_name='ix_avatar_email_primary'""")
        == "2",
        timeout=30,
    )
    path = f"/api/v2.1/repos/{repo}/file/new_history/?path=/sample&per_page=20"
    wait_until("first event", lambda: get()[1]["data"])
    sql(f"""INSERT INTO FileHistory
        SELECT NULL,op_type,CONCAT('author',seq,'@example.invalid'),timestamp - INTERVAL seq SECOND,
        repo_id,commit_id,file_id,file_uuid,path,repo_id_path_md5,size,old_path
        FROM (SELECT * FROM FileHistory WHERE repo_id='{repo}' ORDER BY id DESC LIMIT 1) AS sample
        CROSS JOIN seq_1_to_20;
        INSERT INTO profile_profile (user,nickname,intro,contact_email,is_manually_set_contact_email,list_in_address_book)
        VALUES ('author5@example.invalid',' Test author ','','other@example.invalid',0,0)""")
    with urllib.request.urlopen(server.url + "/api2/server-info/") as response:
        assert response.headers.get("X-Seafile-Discovery") == "hono", response.headers
        discovery = json.load(response)
    assert discovery == server.api("GET", "/api2/server-info/")
    # A web-admin override must bypass the static discovery handler.
    sql(
        "INSERT INTO constance_config (constance_key, value) VALUES ('CLIENT_SSO_VIA_LOCAL_BROWSER', NULL)"
    )
    with urllib.request.urlopen(server.url + "/api2/server-info/") as response:
        assert not response.headers.get("X-Seafile-Discovery")
    sql(
        "DELETE FROM constance_config WHERE constance_key='CLIENT_SSO_VIA_LOCAL_BROWSER'"
    )
    batch = measure("hono")
    assert len({row["creator_email"] for row in batch[1]["data"]}) == 20

    # Verify retention independently of the public route.
    def private(days):
        body = json.dumps(
            dict(
                repo=repo, path="/sample", page=1, count=20, days=days, defaultAvatar=""
            )
        )
        return json.loads(
            sh(
                "docker",
                "exec",
                server.name + "-seafile",
                "curl",
                "-fsS",
                "--unix-socket",
                "/run/seafile-webapi/history.sock",
                "-H",
                "Content-Type: application/json",
                "-d",
                body,
                "http://localhost/history",
            )
        )

    assert private(0)["total_count"] == 0
    assert private(1)["total_count"] == batch[1]["total_count"]
    # A killed process leaves its socket behind and must still come back.
    sh("docker", "exec", server.name + "-seafile", "pkill", "-KILL", "-x", "bun")
    wait_until(
        "restart after a kill",
        lambda: private(1)["total_count"] == batch[1]["total_count"],
        timeout=30,
    )
    sh("docker", "exec", server.name + "-seafile", "sv", "down", "/etc/service/webapi")
    assert discovery == server.api("GET", "/api2/server-info/", auth=False)
    reference = measure(None)
    assert batch == reference, [
        (a, b) for a, b in zip(batch[1]["data"], reference[1]["data"]) if a != b
    ][:1]
    print("history parity passed")
finally:
    teardown(run)
