import pathlib
import sqlite3
import unittest
from contextlib import closing

ROOT = pathlib.Path(__file__).resolve().parents[1]

class SchemaTest(unittest.TestCase):
    """Đầu vào schema dự án; đầu ra assertion về constraints/64-bit."""
    def test_schema(self):
        """Tạo DB RAM, kiểm trùng và lưu size lớn; không sửa DB trên disk."""
        with closing(sqlite3.connect(':memory:')) as db, db:
            db.executescript((ROOT / 'server/database/schema.sql').read_text())
            db.execute("INSERT INTO users(username,salt,password_hash,iterations) VALUES ('a',X'01',X'02',1)")
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("INSERT INTO users(username,salt,password_hash,iterations) VALUES ('a',X'01',X'02',1)")
            db.execute("INSERT INTO resources(owner_id,name,kind) VALUES (1,'root','DIR')")
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("INSERT INTO resources(owner_id,name,kind) VALUES (1,'root2','DIR')")
            db.execute("INSERT INTO resources(owner_id,parent_id,name,kind,size) VALUES (1,1,'large','FILE',32212254720)")
            self.assertEqual(db.execute("SELECT size FROM resources WHERE kind='FILE'").fetchone()[0],32212254720)
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("INSERT INTO resources(owner_id,parent_id,name,kind) VALUES (1,1,'large','DIR')")
