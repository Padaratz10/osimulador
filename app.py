import os
import sqlite3
from datetime import datetime
from typing import Optional, Dict, Any, List, Tuple

from flask import (
    Flask, render_template, request, redirect, url_for, session, flash, g
)
from werkzeug.security import generate_password_hash, check_password_hash


DATABASE_PATH = os.path.join(os.path.dirname(__file__), 'app.db')
SESSION_SECRET = os.environ.get('SESSION_SECRET', 'dev_secret_change_me')


def create_app() -> Flask:
    app = Flask(__name__)
    app.config['SECRET_KEY'] = SESSION_SECRET

    @app.before_request
    def before_request() -> None:
        g.db = get_db()

    @app.teardown_request
    def teardown_request(exception: Optional[BaseException]) -> None:
        db = getattr(g, 'db', None)
        if db is not None:
            db.close()

    ensure_schema()
    ensure_default_admin_user()

    register_routes(app)
    return app


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def ensure_schema() -> None:
    conn = get_db()
    cur = conn.cursor()

    cur.executescript(
        """
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            is_admin INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS disciplines (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE
        );

        CREATE TABLE IF NOT EXISTS questions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            court TEXT NOT NULL CHECK (court IN ('STF','STJ')),
            year INTEGER NOT NULL,
            discipline_id INTEGER NOT NULL,
            repercussao_geral INTEGER NOT NULL DEFAULT 0,
            recurso_repetitivo INTEGER NOT NULL DEFAULT 0,
            qtype TEXT NOT NULL CHECK (qtype IN ('VF','MC')),
            statement TEXT NOT NULL,
            explanation TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY(discipline_id) REFERENCES disciplines(id)
        );

        CREATE TABLE IF NOT EXISTS question_options (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            question_id INTEGER NOT NULL,
            label TEXT NOT NULL,
            text TEXT NOT NULL,
            is_correct INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY(question_id) REFERENCES questions(id),
            UNIQUE(question_id, label)
        );

        CREATE TABLE IF NOT EXISTS user_answers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            question_id INTEGER NOT NULL,
            selected_option_id INTEGER NOT NULL,
            is_correct INTEGER NOT NULL,
            answered_at TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY(user_id) REFERENCES users(id),
            FOREIGN KEY(question_id) REFERENCES questions(id),
            FOREIGN KEY(selected_option_id) REFERENCES question_options(id),
            UNIQUE(user_id, question_id)
        );
        """
    )
    conn.commit()


def ensure_default_admin_user() -> None:
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE username = ?", ("admin",))
    row = cur.fetchone()
    if row is None:
        cur.execute(
            "INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, ?)",
            ("admin", generate_password_hash("admin123"), 1),
        )
        conn.commit()


def get_current_user() -> Optional[sqlite3.Row]:
    user_id = session.get('user_id')
    if not user_id:
        return None
    cur = g.db.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cur.fetchone()


def login_required(func):
    from functools import wraps

    @wraps(func)
    def wrapper(*args, **kwargs):
        if not session.get('user_id'):
            return redirect(url_for('login', next=request.path))
        return func(*args, **kwargs)

    return wrapper


def admin_required(func):
    from functools import wraps

    @wraps(func)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user or not bool(user['is_admin']):
            flash('Acesso restrito ao administrador.', 'error')
            return redirect(url_for('dashboard'))
        return func(*args, **kwargs)

    return wrapper


def register_routes(app: Flask) -> None:
    @app.route('/')
    def index():
        if session.get('user_id'):
            return redirect(url_for('dashboard'))
        return render_template('index.html')

    @app.route('/register', methods=['GET', 'POST'])
    def register():
        if request.method == 'POST':
            username = request.form.get('username', '').strip()
            password = request.form.get('password', '')
            if not username or not password:
                flash('Usuário e senha são obrigatórios.', 'error')
                return render_template('register.html')

            cur = g.db.cursor()
            cur.execute("SELECT id FROM users WHERE username = ?", (username,))
            if cur.fetchone() is not None:
                flash('Nome de usuário já existente.', 'error')
                return render_template('register.html')

            cur.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, generate_password_hash(password)),
            )
            g.db.commit()
            flash('Cadastro realizado. Faça login.', 'success')
            return redirect(url_for('login'))

        return render_template('register.html')

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST':
            username = request.form.get('username', '').strip()
            password = request.form.get('password', '')
            cur = g.db.cursor()
            cur.execute("SELECT * FROM users WHERE username = ?", (username,))
            user = cur.fetchone()
            if user and check_password_hash(user['password_hash'], password):
                session['user_id'] = user['id']
                session['username'] = user['username']
                session['is_admin'] = bool(user['is_admin'])
                next_path = request.args.get('next')
                return redirect(next_path or url_for('dashboard'))
            flash('Credenciais inválidas.', 'error')
        return render_template('login.html')

    @app.route('/logout')
    def logout():
        session.clear()
        return redirect(url_for('index'))

    @app.route('/dashboard')
    @login_required
    def dashboard():
        user = get_current_user()

        # Load filter choices
        cur = g.db.cursor()
        cur.execute("SELECT id, name FROM disciplines ORDER BY name")
        disciplines = cur.fetchall()

        # Accuracy by discipline
        accuracy = compute_accuracy_by_discipline(user['id'])

        return render_template(
            'dashboard.html',
            disciplines=disciplines,
            accuracy=accuracy,
        )

    def compute_accuracy_by_discipline(user_id: int) -> List[Dict[str, Any]]:
        cur = g.db.cursor()
        cur.execute(
            """
            SELECT d.name AS discipline_name,
                   SUM(CASE WHEN ua.is_correct = 1 THEN 1 ELSE 0 END) AS correct_count,
                   COUNT(ua.id) AS total_count,
                   CASE WHEN COUNT(ua.id) = 0 THEN 0.0
                        ELSE ROUND(100.0 * SUM(CASE WHEN ua.is_correct = 1 THEN 1 ELSE 0 END) / COUNT(ua.id), 2)
                   END AS accuracy_percent
            FROM disciplines d
            LEFT JOIN questions q ON q.discipline_id = d.id
            LEFT JOIN user_answers ua ON ua.question_id = q.id AND ua.user_id = ?
            GROUP BY d.id, d.name
            ORDER BY d.name
            """,
            (user_id,),
        )
        rows = cur.fetchall()
        return [dict(row) for row in rows]

    @app.route('/questions')
    @login_required
    def questions_list():
        user = get_current_user()
        filters = {
            'court': request.args.get('court') or '',
            'year': request.args.get('year') or '',
            'discipline_id': request.args.get('discipline_id') or '',
            'rep_geral': request.args.get('rep_geral') or '',
            'rec_repet': request.args.get('rec_repet') or '',
            'only_unanswered': request.args.get('only_unanswered') or '',
            'only_wrong': request.args.get('only_wrong') or '',
        }

        query, params = build_questions_query(user['id'], filters)
        cur = g.db.cursor()
        cur.execute(query, params)
        questions = cur.fetchall()

        cur.execute("SELECT id, name FROM disciplines ORDER BY name")
        disciplines = cur.fetchall()

        return render_template(
            'questions.html',
            questions=questions,
            disciplines=disciplines,
            filters=filters,
        )

    def build_questions_query(user_id: int, filters: Dict[str, str]) -> Tuple[str, Tuple[Any, ...]]:
        where_clauses = []
        params: List[Any] = []

        if filters['court'] in ('STF', 'STJ'):
            where_clauses.append('q.court = ?')
            params.append(filters['court'])

        if filters['year'].isdigit():
            where_clauses.append('q.year = ?')
            params.append(int(filters['year']))

        if filters['discipline_id'].isdigit():
            where_clauses.append('q.discipline_id = ?')
            params.append(int(filters['discipline_id']))

        if filters['rep_geral'] == '1':
            where_clauses.append('q.repercussao_geral = 1')
        if filters['rec_repet'] == '1':
            where_clauses.append('q.recurso_repetitivo = 1')

        base_query = (
            "SELECT q.id, q.statement, q.court, q.year, d.name AS discipline_name, "
            "q.repercussao_geral, q.recurso_repetitivo, q.qtype, "
            "ua.is_correct AS user_is_correct "
            "FROM questions q "
            "JOIN disciplines d ON d.id = q.discipline_id "
            "LEFT JOIN user_answers ua ON ua.question_id = q.id AND ua.user_id = ?"
        )
        params_with_user = [user_id] + params

        if filters['only_unanswered'] == '1':
            where_clauses.append('ua.id IS NULL')
        elif filters['only_wrong'] == '1':
            where_clauses.append('ua.is_correct = 0')

        where_sql = (' WHERE ' + ' AND '.join(where_clauses)) if where_clauses else ''
        order_sql = ' ORDER BY q.created_at DESC, q.id DESC'
        full_query = base_query + where_sql + order_sql
        return full_query, tuple(params_with_user)

    @app.route('/question/<int:question_id>', methods=['GET', 'POST'])
    @login_required
    def question_detail(question_id: int):
        user = get_current_user()
        cur = g.db.cursor()

        cur.execute(
            "SELECT q.*, d.name AS discipline_name FROM questions q "
            "JOIN disciplines d ON d.id = q.discipline_id WHERE q.id = ?",
            (question_id,),
        )
        question = cur.fetchone()
        if not question:
            flash('Questão não encontrada.', 'error')
            return redirect(url_for('questions_list'))

        cur.execute(
            "SELECT * FROM question_options WHERE question_id = ? ORDER BY label",
            (question_id,),
        )
        options = cur.fetchall()

        result: Optional[Dict[str, Any]] = None
        if request.method == 'POST':
            selected_option_id = request.form.get('option')
            if not selected_option_id or not selected_option_id.isdigit():
                flash('Selecione uma alternativa.', 'error')
                return render_template('question.html', question=question, options=options, result=None)

            selected_option_id_int = int(selected_option_id)
            cur.execute(
                "SELECT id, is_correct FROM question_options WHERE id = ? AND question_id = ?",
                (selected_option_id_int, question_id),
            )
            sel = cur.fetchone()
            if not sel:
                flash('Alternativa inválida.', 'error')
                return render_template('question.html', question=question, options=options, result=None)

            is_correct = int(sel['is_correct']) == 1
            upsert_user_answer(user['id'], question_id, selected_option_id_int, 1 if is_correct else 0)

            result = {
                'is_correct': is_correct,
                'message': 'Correta!' if is_correct else 'Errada.',
            }

        # Fetch any existing answer
        cur.execute(
            "SELECT ua.*, qo.label AS selected_label FROM user_answers ua "
            "JOIN question_options qo ON qo.id = ua.selected_option_id "
            "WHERE ua.user_id = ? AND ua.question_id = ?",
            (user['id'], question_id),
        )
        existing_answer = cur.fetchone()

        return render_template(
            'question.html',
            question=question,
            options=options,
            result=result,
            existing_answer=existing_answer,
        )

    def upsert_user_answer(user_id: int, question_id: int, selected_option_id: int, is_correct: int) -> None:
        cur = g.db.cursor()
        cur.execute(
            """
            INSERT INTO user_answers (user_id, question_id, selected_option_id, is_correct, answered_at)
            VALUES (?, ?, ?, ?, datetime('now'))
            ON CONFLICT(user_id, question_id) DO UPDATE SET
                selected_option_id = excluded.selected_option_id,
                is_correct = excluded.is_correct,
                answered_at = excluded.answered_at
            """,
            (user_id, question_id, selected_option_id, is_correct),
        )
        g.db.commit()

    @app.route('/admin/upload', methods=['GET', 'POST'])
    @login_required
    @admin_required
    def admin_upload():
        sample = (
            "[\n"
            "  {\n"
            "    \"type\": \"MC\",\n"
            "    \"court\": \"STF\",\n"
            "    \"year\": 2024,\n"
            "    \"discipline\": \"Direito Constitucional\",\n"
            "    \"repercussao_geral\": true,\n"
            "    \"recurso_repetitivo\": false,\n"
            "    \"statement\": \"Segundo o STF...\",\n"
            "    \"options\": [\n"
            "      {\"label\": \"a\", \"text\": \"Opção A\", \"is_correct\": false},\n"
            "      {\"label\": \"b\", \"text\": \"Opção B\", \"is_correct\": true},\n"
            "      {\"label\": \"c\", \"text\": \"Opção C\", \"is_correct\": false},\n"
            "      {\"label\": \"d\", \"text\": \"Opção D\", \"is_correct\": false},\n"
            "      {\"label\": \"e\", \"text\": \"Opção E\", \"is_correct\": false}\n"
            "    ],\n"
            "    \"explanation\": \"Comentário do gestor...\"\n"
            "  },\n"
            "  {\n"
            "    \"type\": \"VF\",\n"
            "    \"court\": \"STJ\",\n"
            "    \"year\": 2022,\n"
            "    \"discipline\": \"Direito Penal\",\n"
            "    \"repercussao_geral\": false,\n"
            "    \"recurso_repetitivo\": true,\n"
            "    \"statement\": \"Julgue: ...\",\n"
            "    \"correct_answer\": \"V\",\n"
            "    \"explanation\": \"Comentário do gestor...\"\n"
            "  }\n"
            "]"
        )

        if request.method == 'POST':
            payload = request.form.get('payload', '').strip()
            if not payload:
                flash('Cole o JSON das questões.', 'error')
                return render_template('admin_upload.html', sample=sample)
            try:
                import json
                data = json.loads(payload)
                if not isinstance(data, list):
                    raise ValueError('JSON deve ser uma lista de objetos de questão.')
                inserted = import_questions_bulk(data)
                flash(f'{inserted} questão(ões) importadas com sucesso.', 'success')
                return redirect(url_for('admin_upload'))
            except Exception as e:
                flash(f'Erro ao importar: {e}', 'error')
                return render_template('admin_upload.html', sample=sample)

        return render_template('admin_upload.html', sample=sample)

    def import_questions_bulk(items: List[Dict[str, Any]]) -> int:
        cur = g.db.cursor()
        count = 0
        for item in items:
            qtype = (item.get('type') or '').upper()
            if qtype not in ('VF', 'MC'):
                raise ValueError('Campo "type" deve ser VF ou MC.')
            court = item.get('court')
            if court not in ('STF', 'STJ'):
                raise ValueError('Campo "court" deve ser STF ou STJ.')
            try:
                year = int(item.get('year'))
            except Exception:
                raise ValueError('Campo "year" inválido.')
            discipline_name = (item.get('discipline') or '').strip()
            if not discipline_name:
                raise ValueError('Campo "discipline" é obrigatório.')
            rep_geral = 1 if bool(item.get('repercussao_geral')) else 0
            rec_repet = 1 if bool(item.get('recurso_repetitivo')) else 0
            statement = (item.get('statement') or '').strip()
            explanation = (item.get('explanation') or '').strip()
            if not statement or not explanation:
                raise ValueError('Campos "statement" e "explanation" são obrigatórios.')

            # Ensure discipline
            cur.execute("INSERT OR IGNORE INTO disciplines (name) VALUES (?)", (discipline_name,))
            cur.execute("SELECT id FROM disciplines WHERE name = ?", (discipline_name,))
            discipline_row = cur.fetchone()
            discipline_id = int(discipline_row['id'])

            # Insert question
            cur.execute(
                """
                INSERT INTO questions (court, year, discipline_id, repercussao_geral, recurso_repetitivo, qtype, statement, explanation)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (court, year, discipline_id, rep_geral, rec_repet, qtype, statement, explanation),
            )
            question_id = cur.lastrowid

            if qtype == 'MC':
                options = item.get('options') or []
                if not options:
                    raise ValueError('Questão MC requer "options".')
                for opt in options:
                    label = (opt.get('label') or '').strip()
                    text = (opt.get('text') or '').strip()
                    is_correct = 1 if bool(opt.get('is_correct')) else 0
                    if not label or not text:
                        raise ValueError('Cada opção precisa de "label" e "text".')
                    cur.execute(
                        "INSERT INTO question_options (question_id, label, text, is_correct) VALUES (?, ?, ?, ?)",
                        (question_id, label, text, is_correct),
                    )
            else:  # VF
                correct_answer = (item.get('correct_answer') or '').upper()
                if correct_answer not in ('V', 'F'):
                    raise ValueError('Questão VF requer "correct_answer" (V ou F).')
                # Create two standard options V/F
                cur.execute(
                    "INSERT INTO question_options (question_id, label, text, is_correct) VALUES (?, 'V', 'Verdadeiro', ?)",
                    (question_id, 1 if correct_answer == 'V' else 0),
                )
                cur.execute(
                    "INSERT INTO question_options (question_id, label, text, is_correct) VALUES (?, 'F', 'Falso', ?)",
                    (question_id, 1 if correct_answer == 'F' else 0),
                )

            count += 1

        g.db.commit()
        return count


app = create_app()


if __name__ == '__main__':
    port = int(os.environ.get('PORT', '5000'))
    app.run(host='0.0.0.0', port=port, debug=True)