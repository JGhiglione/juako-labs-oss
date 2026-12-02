"""
Juako Labs 2.1 - Universal Memory System
Includes persistent conversation history for multi-turn dialogue, context continuity,
task memories, and isolated project states.
"""
import sqlite3
import json
import time
import hashlib
from pathlib import Path
from typing import Dict, Any, List, Optional

class JuakoUniversalMemory:
    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = db_path or Path(".juako/memory.sqlite")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self):
        with self.conn:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS global_memory (
                key TEXT PRIMARY KEY,
                category TEXT NOT NULL,
                content TEXT NOT NULL,
                updated_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS project_memory (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id TEXT NOT NULL,
                category TEXT NOT NULL,
                key TEXT NOT NULL,
                content TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                updated_at REAL NOT NULL,
                UNIQUE(project_id, category, key)
            );

            CREATE TABLE IF NOT EXISTS conversation_turns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id TEXT NOT NULL,
                sender TEXT NOT NULL,
                text TEXT NOT NULL,
                metadata TEXT,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS task_memory (
                task_id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                goal TEXT NOT NULL,
                selected_ai TEXT,
                selected_skills TEXT,
                state TEXT NOT NULL,
                evidence TEXT,
                duration REAL,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS error_memory (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id TEXT,
                provider TEXT,
                error_type TEXT NOT NULL,
                message TEXT NOT NULL,
                solution_applied TEXT,
                occurred_at REAL NOT NULL
            );
            """)

    def record_turn(self, project_id: str, sender: str, text: str, meta: Optional[Dict[str, Any]] = None):
        with self.conn:
            self.conn.execute(
                "INSERT INTO conversation_turns (project_id, sender, text, metadata, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (project_id, sender, text, json.dumps(meta or {}), time.time())
            )

    def get_recent_turns(self, project_id: str, limit: int = 6) -> List[Dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT sender, text, metadata, created_at FROM conversation_turns WHERE project_id=? ORDER BY id DESC LIMIT ?",
            (project_id, limit)
        ).fetchall()
        result = [dict(r) for r in rows]
        result.reverse() # chronological
        return result

    def set_global(self, key: str, category: str, content: Any):
        data_str = json.dumps(content, ensure_ascii=False) if not isinstance(content, str) else content
        with self.conn:
            self.conn.execute(
                "INSERT INTO global_memory (key, category, content, updated_at) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET category=excluded.category, content=excluded.content, updated_at=excluded.updated_at",
                (key, category, data_str, time.time())
            )

    def get_global(self, key: str) -> Optional[str]:
        row = self.conn.execute("SELECT content FROM global_memory WHERE key=?", (key,)).fetchone()
        return row["content"] if row else None

    def set_project(self, project_id: str, category: str, key: str, content: Any):
        data_str = json.dumps(content, ensure_ascii=False) if not isinstance(content, str) else content
        sha = hashlib.sha256(data_str.encode("utf-8")).hexdigest()
        with self.conn:
            self.conn.execute(
                "INSERT INTO project_memory (project_id, category, key, content, sha256, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(project_id, category, key) DO UPDATE SET "
                "content=excluded.content, sha256=excluded.sha256, updated_at=excluded.updated_at",
                (project_id, category, key, data_str, sha, time.time())
            )

    def get_project_state(self, project_id: str) -> List[Dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT category, key, content, updated_at FROM project_memory WHERE project_id=? ORDER BY updated_at DESC",
            (project_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def record_task(self, task_id: str, project_id: str, goal: str, selected_ai: str, skills: List[str], state: str, evidence: Any = None):
        with self.conn:
            self.conn.execute(
                "INSERT INTO task_memory (task_id, project_id, goal, selected_ai, selected_skills, state, evidence, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (task_id, project_id, goal, selected_ai, json.dumps(skills), state, json.dumps(evidence) if evidence else None, time.time())
            )

    def close(self):
        self.conn.close()
