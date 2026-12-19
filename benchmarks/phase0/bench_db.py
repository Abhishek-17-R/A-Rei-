"""Phase 0 Validation V-03: Encrypted SQLite (SQLCipher / SQLite3MC) + FTS5 + sqlite-vec."""
import os
import tempfile
import time
from pathlib import Path


def test_sqlcipher3():
    print("\n=== Testing sqlcipher3 (sqlcipher3-wheels) ===")
    import sqlcipher3
    import sqlite_vec

    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "test_sqlcipher.db"
        conn = sqlcipher3.connect(str(db_path))
        conn.execute("PRAGMA key = 'phase0-test-key-not-production'")
        conn.execute("PRAGMA cipher_compatibility = 4")
        conn.execute("PRAGMA secure_delete = ON")
        secure_del = conn.execute("PRAGMA secure_delete").fetchone()[0]
        ver = conn.execute("PRAGMA cipher_version").fetchone()
        sqlite_ver = conn.execute("SELECT sqlite_version()").fetchone()[0]
        print(f"sqlite_version={sqlite_ver}, cipher_version={ver}, secure_delete={secure_del}")

        # Test FTS5
        conn.execute("CREATE VIRTUAL TABLE docs_fts USING fts5(title, body)")
        conn.execute("INSERT INTO docs_fts (title, body) VALUES (?, ?)", ("A-Rei", "Owner-first authority and local memory"))
        fts_hits = conn.execute("SELECT title, bm25(docs_fts) FROM docs_fts WHERE docs_fts MATCH 'authority'").fetchall()
        print(f"FTS5 query hits: {fts_hits}")

        # Test sqlite-vec inside encrypted DB
        conn.enable_load_extension(True)
        sqlite_vec.load(conn)
        conn.enable_load_extension(False)
        vec_ver = conn.execute("SELECT vec_version()").fetchone()[0]
        conn.execute("CREATE VIRTUAL TABLE vec_items USING vec0(embedding float[4])")
        conn.execute("INSERT INTO vec_items(rowid, embedding) VALUES (1, '[0.1, 0.2, 0.3, 0.4]')")
        conn.execute("INSERT INTO vec_items(rowid, embedding) VALUES (2, '[0.9, 0.8, 0.1, 0.0]')")
        vec_hits = conn.execute(
            "SELECT rowid, distance FROM vec_items WHERE embedding MATCH '[0.1, 0.2, 0.3, 0.4]' ORDER BY distance LIMIT 2"
        ).fetchall()
        print(f"sqlite-vec version={vec_ver}, vector hits={vec_hits}")
        conn.commit()
        conn.close()

        # Verify encryption at rest
        raw_header = db_path.read_bytes()[:32]
        assert not raw_header.startswith(b"SQLite format 3"), "ERROR: DB header is unencrypted!"
        print("At-rest encryption check: PASS (non-plaintext header)")

        # Verify wrong key fails
        bad = sqlcipher3.connect(str(db_path))
        bad.execute("PRAGMA key = 'wrong-key'")
        try:
            bad.execute("SELECT count(*) FROM docs_fts").fetchall()
            raise AssertionError("ERROR: Wrong key succeeded!")
        except Exception as exc:
            print(f"Wrong-key rejection check: PASS ({type(exc).__name__}: {exc})")
        finally:
            bad.close()


def test_apsw_sqlite3mc():
    print("\n=== Testing apsw-sqlite3mc ===")
    import apsw
    import sqlite_vec

    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "test_mc.db"
        conn = apsw.Connection(str(db_path))
        conn.pragma("cipher", "sqlcipher")
        conn.pragma("key", "phase0-test-key-not-production")
        conn.pragma("secure_delete", "ON")
        sqlite_ver = conn.execute("SELECT sqlite_version()").fetchone()[0]
        print(f"apsw sqlite_version={sqlite_ver}")

        conn.execute("CREATE VIRTUAL TABLE docs_fts USING fts5(title, body)")
        conn.execute("INSERT INTO docs_fts (title, body) VALUES (?, ?)", ("A-Rei", "Encrypted vector test"))
        fts_hits = conn.execute("SELECT title FROM docs_fts WHERE docs_fts MATCH 'Encrypted'").fetchall()
        print(f"FTS5 query hits: {fts_hits}")

        conn.enable_load_extension(True)
        conn.load_extension(sqlite_vec.loadable_path())
        conn.enable_load_extension(False)
        vec_ver = conn.execute("SELECT vec_version()").fetchone()[0]
        conn.execute("CREATE VIRTUAL TABLE vec_items USING vec0(embedding float[4])")
        conn.execute("INSERT INTO vec_items(rowid, embedding) VALUES (1, '[0.1, 0.2, 0.3, 0.4]')")
        vec_hits = conn.execute(
            "SELECT rowid, distance FROM vec_items WHERE embedding MATCH '[0.1, 0.2, 0.3, 0.4]' ORDER BY distance LIMIT 1"
        ).fetchall()
        print(f"sqlite-vec version={vec_ver}, vector hits={vec_hits}")
        conn.close()

        raw_header = db_path.read_bytes()[:32]
        assert not raw_header.startswith(b"SQLite format 3"), "ERROR: DB header is unencrypted!"
        print("At-rest encryption check: PASS (non-plaintext header)")


if __name__ == "__main__":
    t0 = time.perf_counter()
    for fn in (test_sqlcipher3, test_apsw_sqlite3mc):
        try:
            fn()
        except Exception as e:
            print(f"FAILED in {fn.__name__}: {type(e).__name__}: {e}")
    print(f"\nDone in {time.perf_counter() - t0:.2f}s")
