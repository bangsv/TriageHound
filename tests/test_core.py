from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from triagehound.builder import Builder, Observation
from triagehound.export import generate_report
from triagehound.graph import Graph, normalize_path, normalize_user
from triagehound.ingest import ScanOptions, scan
from triagehound.util import parse_timestamp, to_iso


def _payload(data: dict[str, str]) -> str:
    return json.dumps({"EventData": {"Data": [
        {"@Name": k, "#text": v} for k, v in data.items()
    ]}})


class CoreTests(unittest.TestCase):
    def test_path_normalisation(self) -> None:
        self.assertEqual(
            normalize_path(r"\VOLUME{01db6e3ba9900280-9ea9af27}\Windows\System32\cmd.exe")[1],
            r"c:\windows\system32\cmd.exe",
        )
        self.assertEqual(
            normalize_path(r"\SystemRoot\system32\drivers\vm3dmp.sys")[1],
            r"c:\windows\system32\drivers\vm3dmp.sys",
        )
        self.assertEqual(normalize_path(r"C:\Users\Alice\a.exe")[1], r"c:\users\alice\a.exe")

    def test_user_normalisation(self) -> None:
        display, key, ok = normalize_user("CORP\\Alice", "WS01")
        self.assertTrue(ok)
        self.assertEqual(display, "CORP\\Alice")
        self.assertEqual(key, "corp\\alice")
        self.assertFalse(normalize_user("WS01$", "WS01")[2])
        self.assertFalse(normalize_user("NT AUTHORITY\\SYSTEM", "WS01")[2])
        self.assertEqual(normalize_user("bob", "WS01")[1], "ws01\\bob")

    def test_timestamp(self) -> None:
        self.assertEqual(to_iso("2025-11-22 11:26:48.1234567"), "2025-11-22T11:26:48Z")
        self.assertIsNotNone(parse_timestamp("11/22/2025 11:26:48 +00:00"))

    def test_graph_finding_risk(self) -> None:
        g = Graph()
        b = Builder(g, "test", "WS01")
        b.ensure_host("WS01")
        nid = b.ensure_binary(r"C:\Users\alice\evil.exe", "WS01")[0]
        g.add_finding("test_rule", "high", "Test", "Description", node_ids=[nid])
        self.assertEqual(g.nodes[nid]["risk"], 25)
        self.assertEqual(len(g.findings), 1)

    def test_prefetch_bare_system_name_is_not_masquerading(self) -> None:
        """PECmd often lacks a full executable path; that is not masquerading."""
        g = Graph()
        b = Builder(g, "test", "WS01")
        b.observe(Observation(
            artifact="Prefetch", action="EXECUTED", host="WS01",
            path="SVCHOST.EXE", name="SVCHOST.EXE", source_file="PECmd.csv",
        ))
        b.finish()
        self.assertFalse(any(f["rule_id"] == "masquerading" for f in g.findings))

    def test_mft_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "triage"
            root.mkdir()
            headers = ["EntryNumber", "SequenceNumber", "InUse", "ParentEntryNumber",
                       "ParentPath", "FileName", "Extension", "FileSize", "IsDirectory",
                       "IsAds", "Created0x10", "LastModified0x10", "LastRecordChange0x10",
                       "LastAccess0x10", "HasAds", "ZoneIdContents", "SourceFile"]
            import csv
            with open(root / "MFTECmd_$MFT_Output.csv", "w", encoding="utf-8-sig", newline="") as fh:
                writer = csv.DictWriter(fh, fieldnames=headers)
                writer.writeheader()
                writer.writerow({
                    "EntryNumber": "42", "SequenceNumber": "1", "InUse": "True",
                    "ParentPath": r"Users\alice\Downloads", "FileName": "invoice.exe",
                    "Extension": "exe", "FileSize": "12345", "IsDirectory": "False",
                    "IsAds": "False", "Created0x10": "2025-11-22 11:00:00",
                    "LastModified0x10": "2025-11-22 11:01:00", "HasAds": "False",
                    "SourceFile": r"C:\$MFT",
                })
            result = scan(ScanOptions(input_dir=root, case_dir=Path(tmp) / "case",
                                      name="MFT", tools="off"))
            mft = [r for r in result.graph_data["records"] if r["artifact"] == "MFT"]
            self.assertEqual(len(mft), 1)
            self.assertEqual(mft[0]["path"], r"C:\Users\alice\Downloads\invoice.exe")
            self.assertTrue(mft[0]["node_ids"])

    def test_uac_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "uac-case"
            (root / "live_response/network").mkdir(parents=True)
            (root / "live_response/process").mkdir(parents=True)
            (root / "live_response/containers").mkdir(parents=True)
            (root / "[root]/etc").mkdir(parents=True)
            (root / "uac.log").write_text("UAC test\n", encoding="utf-8")
            (root / "live_response/network/hostname.txt").write_text("linux-test\n", encoding="utf-8")
            (root / "live_response/system").mkdir(parents=True)
            (root / "live_response/system/uname_-a.txt").write_text("Linux linux-test 6.8 x86_64\n", encoding="utf-8")
            (root / "live_response/process/ps_-ef.txt").write_text(
                "UID PID PPID C STIME TTY TIME CMD\n"
                "root 1 0 0 10:00 ? 00:00:01 /sbin/init\n"
                "alice 42 1 0 10:01 ? 00:00:00 /bin/bash -i\n",
                encoding="utf-8",
            )
            (root / "[root]/etc/passwd").write_text(
                "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n",
                encoding="utf-8",
            )
            (root / "[root]/etc/group").write_text("alice:x:1000:\nsudo:x:27:alice\n", encoding="utf-8")
            (root / "live_response/network/ss_-tlnp.txt").write_text(
                "State Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n"
                "LISTEN 0 4096 0.0.0.0:8088 0.0.0.0:* users:((\"python\",pid=42,fd=3))\n",
                encoding="utf-8",
            )
            (root / "live_response/containers/docker_container_ls_--all_--size.txt").write_text(
                "CONTAINER ID  IMAGE  COMMAND  CREATED  STATUS  PORTS  NAMES  SIZE\n"
                "abc123  test:1  \"run\"  1 min  Up  0.0.0.0:8088->8088/tcp  app  1MB\n",
                encoding="utf-8",
            )
            (root / "live_response/containers/docker_container_logs_abc123.txt").write_text(
                '192.168.1.5 - - [01/Nov/2025:10:00:00 +0000] "GET / HTTP/1.1" 200 2 "-" "python-requests/2.0"\n'
                '192.168.1.5 - - [01/Nov/2025:10:01:00 +0000] "POST /superset/sql_json/ HTTP/1.1" 200 2 "-" "python-requests/2.0"\n',
                encoding="utf-8",
            )
            result = scan(ScanOptions(input_dir=root, case_dir=Path(tmp) / "case",
                                      name="UAC", tools="off"))
            data = result.graph_data
            self.assertEqual(data["meta"]["hosts"], ["linux-test"])
            self.assertTrue(any(n["label"] == "alice" for n in data["nodes"] if n["kind"] == "User"))
            self.assertTrue(any(n["kind"] == "Process" for n in data["nodes"]))
            self.assertTrue(any(n["kind"] == "Container" for n in data["nodes"]))
            self.assertTrue(any(f["rule_id"] == "uac_http_sql" for f in data["findings"]))
            self.assertTrue(any(r["artifact"] == "UAC HTTP access" for r in data["records"]))
            self.assertTrue(any(s["artifact"] == "UAC HTTP access" for s in data["sources"]))

    def test_hash_and_artifact_nodes(self) -> None:
        graph = Graph()
        builder = Builder(graph, "hash-case", "WS01")
        builder.observe(Observation(
            "Amcache", "PRESENT", host="WS01", path=r"C:\Tools\payload.exe",
            source_file="C/Amcache.hve",
            attrs={"sha1": "a" * 40, "sha256": "b" * 64, "version": "1.0"},
        ))
        builder.finish()
        data = graph.finalize()
        hashes = [n for n in data["nodes"] if n["kind"] == "Hash"]
        self.assertEqual(len(hashes), 2)
        artifacts = [n for n in data["nodes"] if n["kind"] == "Artifact"]
        self.assertEqual(len(artifacts), 1)
        record = data["records"][0]
        node_ids = set(record["node_ids"])
        self.assertTrue(any(n["kind"] == "Hash" and n["id"] in node_ids for n in data["nodes"]))
        self.assertTrue(any(n["kind"] == "Artifact" and n["id"] in node_ids for n in data["nodes"]))
        self.assertTrue(any(e["kind"] == "HAS_HASH" for e in data["edges"]))

    def test_mini_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "triage"
            root.mkdir()
            headers = ["RecordNumber", "EventRecordId", "TimeCreated", "EventId", "Level",
                       "Provider", "Channel", "ProcessId", "ThreadId", "Computer", "UserId",
                       "UserName", "RemoteHost", "PayloadData1", "Payload", "SourceFile"]
            rows = [
                {
                    "TimeCreated": "2025-11-22 11:26:48.1234567", "EventId": "4688",
                    "Channel": "Security", "Computer": "WS01",
                    "Payload": _payload({
                        "SubjectUserName": "alice", "SubjectDomainName": "CORP",
                        "NewProcessName": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                        "CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgA",
                        "ParentProcessName": r"C:\Windows\explorer.exe",
                    }),
                },
                {
                    "TimeCreated": "2025-11-22 11:27:10", "EventId": "4624",
                    "Channel": "Security", "Computer": "WS01",
                    "Payload": _payload({
                        "TargetUserName": "alice", "TargetDomainName": "CORP",
                        "LogonType": "10", "IpAddress": "8.8.8.8",
                    }),
                },
                {
                    "TimeCreated": "2025-11-22 11:28:00", "EventId": "7045",
                    "Channel": "System", "Computer": "WS01",
                    "Payload": _payload({
                        "ServiceName": "PSEXESVC", "ImagePath": r"C:\Windows\Temp\psexesvc.exe",
                        "ServiceType": "user mode service", "StartType": "demand start",
                    }),
                },
            ]
            import csv
            with open(root / "EvtxECmd_Output.csv", "w", encoding="utf-8-sig", newline="") as fh:
                writer = csv.DictWriter(fh, fieldnames=headers)
                writer.writeheader()
                for row in rows:
                    writer.writerow({h: row.get(h, "") for h in headers})
            with open(root / "PECmd_Output.csv", "w", encoding="utf-8-sig", newline="") as fh:
                writer = csv.DictWriter(fh, fieldnames=[
                    "ExecutableName", "FullPath", "RunCount", "LastRun", "Hash", "Size",
                    "Version", "Volume0Serial", "Volume0Name", "Directories", "FilesLoaded",
                ])
                writer.writeheader()
                writer.writerow({
                    "ExecutableName": "EVIL.EXE",
                    "FullPath": r"\VOLUME{01db6e3ba9900280-9ea9af27}\Users\alice\AppData\Local\Temp\evil.exe",
                    "RunCount": "2", "LastRun": "2025-11-22 11:25:00",
                })
            result = scan(ScanOptions(
                input_dir=root,
                case_dir=Path(tmp) / "case",
                name="Mini",
                tools="off",
            ))
            data = result.graph_data
            self.assertGreater(data["meta"]["counts"]["nodes"], 5)
            self.assertGreaterEqual(data["meta"]["counts"]["records"], 4)
            self.assertTrue(any(r["node_ids"] for r in data["records"]))
            self.assertTrue(any(r.get("record_id") for r in data["timeline"]))
            self.assertTrue(any(f["rule_id"] == "powershell_suspicious" for f in data["findings"]))
            self.assertTrue(any(f["rule_id"] == "external_logon" for f in data["findings"]))
            self.assertTrue(any(f["rule_id"] == "suspicious_service" for f in data["findings"]))
            self.assertTrue((Path(tmp) / "case" / "graph.json").exists())
            report_path = generate_report(Path(tmp) / "case")
            self.assertTrue(report_path.exists())
            report = report_path.read_text(encoding="utf-8")
            self.assertIn("window.__CASE_DATA__", report)
            self.assertIn("TriageHound", report)


if __name__ == "__main__":
    unittest.main()
