import os
import csv
import io
import json
import re
from datetime import datetime
import time
import logging
from urllib.parse import urljoin, urlparse

from flask import Blueprint, Response, flash, redirect, render_template, request, session, url_for

from app import db
from app.models import AuditReport, Client, Dork, DorkCategory, DorkTemplate, Engagement, Finding


bp = Blueprint("main", __name__)


logger = logging.getLogger(__name__)


_RATE_LIMIT: dict[str, list[float]] = {}


def _client_ip() -> str:
    forwarded = (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
    return forwarded or (request.remote_addr or "unknown")


def _is_rate_limited(key: str, limit: int, window_seconds: int) -> bool:
    now = time.time()
    bucket = _RATE_LIMIT.get(key, [])
    bucket = [t for t in bucket if now - t < window_seconds]
    if len(bucket) >= limit:
        _RATE_LIMIT[key] = bucket
        return True
    bucket.append(now)
    _RATE_LIMIT[key] = bucket
    return False


def _is_authenticated() -> bool:
    return session.get("authenticated") is True


def _require_auth():
    if not _is_authenticated():
        return redirect(url_for("main.login"))
    return None


@bp.get("/")
def index():
    if _is_authenticated():
        return redirect(url_for("main.dashboard"))
    return redirect(url_for("main.login"))


@bp.get("/favicon.ico")
def favicon():
    return redirect(url_for("static", filename="img/herzog-developer-icon.svg"))


@bp.get("/static/img/logo.jpg")
def legacy_logo():
    return redirect(url_for("static", filename="img/herzog-developer-icon.svg"))


@bp.get("/.well-known/security.txt")
def security_txt():
    body = (
        "Contact: mailto:security@localhost\n"
        "Preferred-Languages: pt-BR, en\n"
        "Policy: https://localhost/security\n"
    )
    return Response(body, mimetype="text/plain")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip = _client_ip()
        if _is_rate_limited(f"login:{ip}", limit=10, window_seconds=300):
            logger.warning("rate_limit login ip=%s", ip)
            flash("Muitas tentativas. Aguarde alguns minutos e tente novamente.")
            return render_template("login.html", help_section="login")
        password = (request.form.get("password", "") or "").strip()
        expected = (os.getenv("APP_PASSWORD", "") or "").strip()
        if expected and password == expected:
            session["authenticated"] = True
            logger.info("login ok ip=%s", ip)
            return redirect(url_for("main.dashboard"))
        logger.warning("login failed ip=%s", ip)
        flash("Senha inválida.")

    return render_template("login.html", help_section="login")


@bp.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("main.login"))


@bp.get("/dashboard")
def dashboard():
    guard = _require_auth()
    if guard is not None:
        return guard

    clients_count = Client.query.count()
    engagements_count = Engagement.query.count()
    findings_count = Finding.query.count()
    return render_template(
        "dashboard.html",
        clients_count=clients_count,
        engagements_count=engagements_count,
        findings_count=findings_count,
        help_section="dashboard",
    )


@bp.get("/help")
def help_page():
    guard = _require_auth()
    if guard is not None:
        return guard

    return render_template("help.html", help_section="help")


@bp.get("/help/fragment/<section>")
def help_fragment(section: str):
    allowed = {
        "login",
        "dashboard",
        "clients",
        "engagements",
        "findings",
        "dorks",
        "dork_categories",
        "templates",
        "template_use",
        "roe",
        "evidence",
        "comms",
        "playbooks",
        "findings_types",
    }
    if section not in allowed:
        section = "help"

    if section != "login":
        guard = _require_auth()
        if guard is not None:
            return guard

    return render_template("help_fragment.html", section=section)


@bp.route("/clients", methods=["GET", "POST"])
def clients():
    guard = _require_auth()
    if guard is not None:
        return guard

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not name:
            flash("Nome do cliente é obrigatório.")
        else:
            client = Client(
                name=name,
                contact_name=request.form.get("contact_name") or None,
                contact_email=request.form.get("contact_email") or None,
                contact_phone=request.form.get("contact_phone") or None,
            )
            db.session.add(client)
            db.session.commit()
            return redirect(url_for("main.clients"))

    items = Client.query.order_by(Client.created_at.desc()).all()
    return render_template("clients.html", items=items, help_section="clients")


@bp.route("/engagements", methods=["GET", "POST"])
def engagements():
    guard = _require_auth()
    if guard is not None:
        return guard

    clients = Client.query.order_by(Client.name.asc()).all()

    if request.method == "POST":
        client_id = request.form.get("client_id")
        title = (request.form.get("title") or "").strip()
        if not client_id or not title:
            flash("Cliente e título são obrigatórios.")
        else:
            engagement = Engagement(
                client_id=int(client_id),
                title=title,
                scope=request.form.get("scope") or None,
                authorized_by=request.form.get("authorized_by") or None,
                start_date=request.form.get("start_date") or None,
                end_date=request.form.get("end_date") or None,
            )
            db.session.add(engagement)
            db.session.commit()
            return redirect(url_for("main.engagements"))

    items = Engagement.query.order_by(Engagement.created_at.desc()).all()
    return render_template(
        "engagements.html",
        items=items,
        clients=clients,
        help_section="engagements",
    )


@bp.route("/findings", methods=["GET", "POST"])
def findings():
    guard = _require_auth()
    if guard is not None:
        return guard

    engagements = Engagement.query.order_by(Engagement.created_at.desc()).all()

    if request.method == "POST":
        engagement_id = request.form.get("engagement_id")
        title = (request.form.get("title") or "").strip()
        severity = (request.form.get("severity") or "Média").strip()
        if not engagement_id or not title:
            flash("Avaliação e título são obrigatórios.")
        else:
            finding = Finding(
                engagement_id=int(engagement_id),
                title=title,
                severity=severity,
                description=request.form.get("description") or None,
                evidence=request.form.get("evidence") or None,
                recommendation=request.form.get("recommendation") or None,
            )
            db.session.add(finding)
            db.session.commit()
            return redirect(url_for("main.findings"))

    items = Finding.query.order_by(Finding.created_at.desc()).all()
    return render_template(
        "findings.html",
        items=items,
        engagements=engagements,
        help_section="findings",
    )


@bp.route("/dorks/categories", methods=["GET", "POST"])
def dork_categories():
    guard = _require_auth()
    if guard is not None:
        return guard

    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        if not name:
            flash("Nome da categoria é obrigatório.")
        else:
            exists = DorkCategory.query.filter_by(name=name).first()
            if exists:
                flash("Já existe uma categoria com esse nome.")
            else:
                cat = DorkCategory(
                    name=name,
                    description=request.form.get("description") or None,
                )
                db.session.add(cat)
                db.session.commit()
                return redirect(url_for("main.dork_categories"))

    items = DorkCategory.query.order_by(DorkCategory.name.asc()).all()
    return render_template("dork_categories.html", items=items, help_section="dork_categories")


@bp.route("/dorks", methods=["GET", "POST"])
def dorks():
    guard = _require_auth()
    if guard is not None:
        return guard

    q = (request.args.get("q") or "").strip()
    category_filter = (request.args.get("category") or "").strip()
    status_filter = (request.args.get("status") or "").strip()

    categories = DorkCategory.query.order_by(DorkCategory.name.asc()).all()
    engagements = Engagement.query.order_by(Engagement.created_at.desc()).all()

    if request.method == "POST":
        title = (request.form.get("title") or "").strip()
        query_text = (request.form.get("query") or "").strip()
        purpose = (request.form.get("purpose") or "").strip() or None
        tags = (request.form.get("tags") or "").strip()
        notes = (request.form.get("notes") or "").strip()
        if not title or not query_text:
            flash("Título e query são obrigatórios.")
        else:
            category_id = request.form.get("category_id")
            engagement_id = request.form.get("engagement_id")
            dork = Dork(
                title=title,
                query_text=query_text,
                purpose=purpose,
                tags=tags or None,
                notes=notes or None,
                status=(request.form.get("status") or "Rascunho").strip() or "Rascunho",
                category_id=int(category_id) if category_id else None,
                engagement_id=int(engagement_id) if engagement_id else None,
            )
            db.session.add(dork)
            db.session.commit()
            return redirect(url_for("main.dorks"))

    items_query = db.session.query(Dork)
    if q:
        like = f"%{q}%"
        items_query = items_query.filter(
            (Dork.title.ilike(like))
            | (Dork.query_text.ilike(like))
            | (Dork.tags.ilike(like))
        )

    if category_filter:
        try:
            items_query = items_query.filter(Dork.category_id == int(category_filter))
        except ValueError:
            pass

    if status_filter:
        items_query = items_query.filter(Dork.status == status_filter)

    items = items_query.order_by(Dork.created_at.desc()).all()
    return render_template(
        "dorks.html",
        items=items,
        q=q,
        category_filter=category_filter,
        status_filter=status_filter,
        categories=categories,
        engagements=engagements,
        help_section="dorks",
    )


@bp.route("/dorks/import", methods=["GET", "POST"])
def dorks_import():
    guard = _require_auth()
    if guard is not None:
        return guard

    if request.method == "POST":
        upload = request.files.get("file")
        if upload is None or not upload.filename:
            flash("Selecione um arquivo CSV para importar.")
            return redirect(url_for("main.dorks_import"))

        try:
            raw = upload.stream.read()
            text = raw.decode("utf-8-sig")
        except Exception:
            flash("Não foi possível ler o arquivo. Use um CSV em UTF-8.")
            return redirect(url_for("main.dorks_import"))

        reader = csv.DictReader(io.StringIO(text))
        if reader.fieldnames is None:
            flash("CSV inválido: não foi possível identificar o cabeçalho.")
            return redirect(url_for("main.dorks_import"))

        imported = 0
        skipped = 0
        errors = 0

        for idx, row in enumerate(reader, start=2):
            try:
                title = (row.get("title") or "").strip()
                query_text = (row.get("query_text") or row.get("query") or "").strip()
                purpose = (row.get("purpose") or "").strip() or None
                tags = (row.get("tags") or "").strip() or None
                notes = (row.get("notes") or "").strip() or None
                status = (row.get("status") or "Rascunho").strip() or "Rascunho"
                category_name = (row.get("category") or "").strip()

                if not title or not query_text:
                    skipped += 1
                    continue

                category_id = None
                if category_name:
                    cat = DorkCategory.query.filter_by(name=category_name).first()
                    if cat is None:
                        cat = DorkCategory(name=category_name, description=None)
                        db.session.add(cat)
                        db.session.flush()
                    category_id = cat.id

                exists = (
                    db.session.query(Dork)
                    .filter(Dork.title == title)
                    .filter(Dork.query_text == query_text)
                    .first()
                )
                if exists is not None:
                    skipped += 1
                    continue

                dork = Dork(
                    title=title,
                    query_text=query_text,
                    purpose=purpose,
                    tags=tags,
                    notes=notes,
                    status=status,
                    category_id=category_id,
                    engagement_id=None,
                )
                db.session.add(dork)
                imported += 1
            except Exception:
                errors += 1

        db.session.commit()
        flash(f"Importação concluída: {imported} importados, {skipped} ignorados, {errors} com erro.")
        return redirect(url_for("main.dorks"))

    return render_template("dorks_import.html", help_section="dorks")


def _safe_int(value: str, default: int, min_value: int, max_value: int) -> int:
    try:
        parsed = int(value)
    except Exception:
        return default
    return max(min_value, min(max_value, parsed))


def _normalize_base_url(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    if not value.startswith("http://") and not value.startswith("https://"):
        value = "https://" + value
    parsed = urlparse(value)
    if not parsed.netloc:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def _extract_links(html: str, base_url: str) -> set[str]:
    try:
        from bs4 import BeautifulSoup  # type: ignore
    except Exception:
        return set()

    links: set[str] = set()
    soup = BeautifulSoup(html, "html.parser")
    for a in soup.find_all("a", href=True):
        href = (a.get("href") or "").strip()
        if not href:
            continue
        absolute = urljoin(base_url, href)
        links.add(absolute)
    return links


def _fetch_text(url: str, timeout_seconds: int = 10) -> str:
    import requests  # type: ignore

    resp = requests.get(
        url,
        timeout=timeout_seconds,
        headers={"User-Agent": "canivetesuico-site/1.0"},
        allow_redirects=True,
    )
    resp.raise_for_status()
    return resp.text


def _fetch_response(url: str, timeout_seconds: int = 10, method: str = "GET"):
    import requests  # type: ignore

    func = requests.get if method.upper() == "GET" else requests.head
    resp = func(
        url,
        timeout=timeout_seconds,
        headers={"User-Agent": "canivetesuico-site/1.0"},
        allow_redirects=True,
    )
    return resp


def _header_get(headers: dict, name: str) -> str:
    for k, v in headers.items():
        if k.lower() == name.lower():
            return str(v)
    return ""


def _add_finding(findings: list[dict], title: str, severity: str, description: str, evidence: str, recommendation: str):
    findings.append(
        {
            "title": title,
            "severity": severity,
            "description": description,
            "evidence": evidence,
            "recommendation": recommendation,
        }
    )


def _audit_target(target: str, base_url: str, max_pages: int, timeout_seconds: int, advanced: bool) -> dict:
    findings: list[dict] = []
    meta: dict = {
        "target": target,
        "base_url": base_url,
        "advanced": advanced,
        "max_pages": max_pages,
        "timeout_seconds": timeout_seconds,
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }

    # Baseline request
    try:
        r = _fetch_response(base_url, timeout_seconds=timeout_seconds, method="GET")
        headers = dict(r.headers)
        status_code = getattr(r, "status_code", None)
        meta["status_code"] = status_code
        meta["final_url"] = getattr(r, "url", base_url)
    except Exception as e:
        _add_finding(
            findings,
            "Falha ao acessar URL",
            "Alta",
            "Não foi possível acessar o alvo para iniciar a auditoria.",
            f"Erro: {type(e).__name__}",
            "Verifique conectividade, DNS, firewall e se a URL está correta.",
        )
        return {"meta": meta, "findings": findings}

    # HTTPS enforcement
    if base_url.startswith("http://"):
        https_variant = "https://" + base_url[len("http://"):]
        try:
            r2 = _fetch_response(https_variant, timeout_seconds=timeout_seconds, method="GET")
            if getattr(r2, "status_code", 0) >= 200:
                _add_finding(
                    findings,
                    "HTTPS não é padrão",
                    "Média",
                    "O alvo foi informado em HTTP. É recomendado forçar HTTPS e redirecionar HTTP→HTTPS.",
                    f"Testado: {https_variant} (status {getattr(r2, 'status_code', 'n/a')})",
                    "Implemente redirecionamento permanente e habilite HSTS.",
                )
        except Exception:
            pass

    # Security headers
    hsts = _header_get(headers, "Strict-Transport-Security")
    if not hsts and base_url.startswith("https://"):
        _add_finding(
            findings,
            "HSTS ausente",
            "Média",
            "Strict-Transport-Security não foi encontrado.",
            "Header ausente",
            "Habilite HSTS (com max-age adequado) após validar HTTPS em todos os subdomínios necessários.",
        )
    csp = _header_get(headers, "Content-Security-Policy")
    if not csp:
        _add_finding(
            findings,
            "CSP ausente",
            "Média",
            "Content-Security-Policy não foi encontrado.",
            "Header ausente",
            "Defina CSP (ao menos report-only inicialmente) para reduzir risco de XSS.",
        )
    xcto = _header_get(headers, "X-Content-Type-Options")
    if xcto.lower() != "nosniff":
        _add_finding(
            findings,
            "X-Content-Type-Options ausente",
            "Baixa",
            "X-Content-Type-Options: nosniff não foi encontrado.",
            f"Valor: {xcto or 'ausente'}",
            "Adicione X-Content-Type-Options: nosniff.",
        )
    refp = _header_get(headers, "Referrer-Policy")
    if not refp:
        _add_finding(
            findings,
            "Referrer-Policy ausente",
            "Baixa",
            "Referrer-Policy não foi encontrado.",
            "Header ausente",
            "Defina uma política como strict-origin-when-cross-origin.",
        )

    # Cookies flags
    set_cookie = _header_get(headers, "Set-Cookie")
    if set_cookie:
        lower = set_cookie.lower()
        if "secure" not in lower and base_url.startswith("https://"):
            _add_finding(
                findings,
                "Cookie sem Secure",
                "Média",
                "Foi encontrado Set-Cookie sem flag Secure.",
                "Set-Cookie presente (verifique flags)",
                "Defina Secure em cookies de sessão/identificação.",
            )
        if "httponly" not in lower:
            _add_finding(
                findings,
                "Cookie sem HttpOnly",
                "Média",
                "Foi encontrado Set-Cookie sem flag HttpOnly.",
                "Set-Cookie presente (verifique flags)",
                "Defina HttpOnly em cookies de sessão/identificação.",
            )
        if "samesite" not in lower:
            _add_finding(
                findings,
                "Cookie sem SameSite",
                "Baixa",
                "Foi encontrado Set-Cookie sem atributo SameSite.",
                "Set-Cookie presente (verifique flags)",
                "Considere SameSite=Lax/Strict conforme o fluxo de autenticação.",
            )

    # robots/sitemap/security.txt
    for path, title in [
        ("/robots.txt", "robots.txt"),
        ("/sitemap.xml", "sitemap.xml"),
        ("/.well-known/security.txt", "security.txt"),
    ]:
        try:
            rr = _fetch_response(urljoin(base_url, path), timeout_seconds=timeout_seconds, method="GET")
            if getattr(rr, "status_code", 0) == 200:
                meta[f"found_{title}"] = True
        except Exception:
            pass

    if not meta.get("found_security.txt"):
        _add_finding(
            findings,
            "security.txt ausente",
            "Info",
            "Não foi encontrado /.well-known/security.txt.",
            "Ausente",
            "Considere publicar security.txt com canal de contato e política de disclosure.",
        )

    # Common exposures (safe GET)
    exposures = [
        ("/.git/HEAD", "Possível exposição de .git", "Alta"),
        ("/.env", "Possível exposição de .env", "Alta"),
        ("/phpinfo.php", "phpinfo exposto", "Média"),
        ("/.DS_Store", "Arquivo .DS_Store exposto", "Baixa"),
        ("/server-status", "Apache server-status exposto", "Média"),
    ]
    for path, title, sev in exposures:
        try:
            rr = _fetch_response(urljoin(base_url, path), timeout_seconds=timeout_seconds, method="GET")
            code = getattr(rr, "status_code", 0)
            if code == 200:
                _add_finding(
                    findings,
                    title,
                    sev,
                    f"O endpoint {path} respondeu com 200.",
                    f"GET {path} -> 200",
                    "Restrinja acesso, remova o artefato do deploy e revise configurações de servidor.",
                )
        except Exception:
            continue

    # Crawl para coletar URLs e parâmetros
    crawled = _crawl_site(base_url, max_pages=max_pages, timeout_seconds=timeout_seconds)
    meta["crawled_urls"] = len(crawled)

    param_names: set[str] = set()
    query_urls: list[str] = []
    for u in crawled:
        pu = urlparse(u)
        if pu.query:
            query_urls.append(u)
            for part in pu.query.split("&"):
                name = part.split("=", 1)[0].strip()
                if name:
                    param_names.add(name)

    hot = {"redirect", "return", "next", "url", "file", "path", "download", "token"}
    risky_params = sorted([p for p in param_names if p.lower() in hot])
    if risky_params:
        _add_finding(
            findings,
            "Parâmetros potencialmente perigosos",
            "Info",
            "Foram observados parâmetros frequentemente associados a redirecionamento, download ou file/path.",
            ", ".join(risky_params),
            "Revise validações server-side (allowlist de destinos, normalização de paths, etc.).",
        )

    # Modo avançado: testes ativos leves e controlados
    if advanced and query_urls:
        sample = query_urls[0]
        pu = urlparse(sample)
        pairs = pu.query.split("&")
        if pairs:
            first = pairs[0].split("=", 1)[0]
            payload = "canivetesuico_test_123"
            test_url = sample.split("?", 1)[0] + "?" + first + "=" + payload
            try:
                rr = _fetch_response(test_url, timeout_seconds=timeout_seconds, method="GET")
                body = getattr(rr, "text", "") or ""
                if payload in body:
                    _add_finding(
                        findings,
                        "Reflexão de input (potencial XSS)",
                        "Média",
                        "Um payload simples apareceu refletido na resposta. Isso pode indicar pontos propensos a XSS/reflection.",
                        f"URL: {test_url}",
                        "Valide e escape output; aplique encoding contextual e considere CSP.",
                    )
            except Exception:
                pass

        # Open redirect heurístico
        redirect_params = [p for p in risky_params if p.lower() in {"redirect", "return", "next", "url"}]
        if redirect_params:
            param = redirect_params[0]
            payload_url = "https://example.com"
            test_url = base_url.rstrip("/") + "/?" + param + "=" + payload_url
            try:
                rr = _fetch_response(test_url, timeout_seconds=timeout_seconds, method="GET")
                loc = _header_get(dict(rr.headers), "Location")
                if payload_url in loc:
                    _add_finding(
                        findings,
                        "Possível open redirect",
                        "Média",
                        "O parâmetro de redirecionamento parece refletir destinos externos no header Location.",
                        f"URL: {test_url} | Location: {loc}",
                        "Implemente allowlist de destinos/paths internos e bloqueie esquemas externos.",
                    )
            except Exception:
                pass

    return {"meta": meta, "findings": findings}


@bp.route("/audit", methods=["GET", "POST"])
def audit():
    guard = _require_auth()
    if guard is not None:
        return guard

    if request.method == "POST":
        ip = _client_ip()
        if _is_rate_limited(f"audit:{ip}", limit=5, window_seconds=300):
            logger.warning("rate_limit audit ip=%s", ip)
            flash("Muitas auditorias em pouco tempo. Aguarde alguns minutos e tente novamente.")
            return redirect(url_for("main.audit"))
        target = (request.form.get("target") or "").strip()
        base_url = _normalize_base_url(target)
        if not base_url:
            flash("Informe uma URL válida.")
            return redirect(url_for("main.audit"))

        if _is_rate_limited(f"audit_target:{ip}:{base_url}", limit=3, window_seconds=300):
            logger.warning("rate_limit audit_target ip=%s base_url=%s", ip, base_url)
            flash("Muitas auditorias repetidas para o mesmo alvo. Aguarde alguns minutos e tente novamente.")
            return redirect(url_for("main.audit"))

        acknowledge = request.form.get("ack") == "on"
        if not acknowledge:
            flash("Confirme que você tem autorização para auditar este alvo.")
            return redirect(url_for("main.audit"))

        justification = (request.form.get("justification") or "").strip()
        if not justification:
            flash("Informe ROE/justificativa (autorização/ticket/contrato).")
            return redirect(url_for("main.audit"))

        mode = (request.form.get("mode") or "standard").strip().lower()
        advanced = mode == "advanced"
        max_pages = _safe_int(request.form.get("max_pages") or "", default=50, min_value=10, max_value=300)
        timeout_seconds = _safe_int(request.form.get("timeout_seconds") or "", default=10, min_value=3, max_value=30)

        if advanced:
            max_pages = min(max_pages, 60)
            timeout_seconds = min(timeout_seconds, 10)

        logger.info(
            "audit start ip=%s target=%s base_url=%s mode=%s max_pages=%s timeout=%s",
            ip,
            target,
            base_url,
            "advanced" if advanced else "standard",
            max_pages,
            timeout_seconds,
        )

        result = _audit_target(target=target, base_url=base_url, max_pages=max_pages, timeout_seconds=timeout_seconds, advanced=advanced)
        try:
            result.setdefault("meta", {})
            result["meta"]["justification"] = justification
        except Exception:
            pass
        report = AuditReport(
            target=target,
            base_url=base_url,
            mode="advanced" if advanced else "standard",
            max_pages=max_pages,
            timeout_seconds=timeout_seconds,
            report_json=json.dumps(result, ensure_ascii=False),
        )
        db.session.add(report)
        db.session.commit()
        logger.info("audit done ip=%s report_id=%s findings=%s", ip, report.id, len(result.get("findings") or []))
        return redirect(url_for("main.audit_report", report_id=report.id))

    return render_template("audit.html", help_section="audit")


@bp.get("/audit/<int:report_id>")
def audit_report(report_id: int):
    guard = _require_auth()
    if guard is not None:
        return guard

    report = db.get_or_404(AuditReport, report_id)
    try:
        data = json.loads(report.report_json)
    except Exception:
        data = {"meta": {}, "findings": []}

    view = (request.args.get("view") or "technical").strip().lower()
    if view not in {"technical", "executive"}:
        view = "technical"

    findings = data.get("findings") or []
    severity_order = {"Alta": 3, "Média": 2, "Baixa": 1, "Info": 0}
    counts = {"Alta": 0, "Média": 0, "Baixa": 0, "Info": 0}
    for f in findings:
        sev = (f.get("severity") or "Info").strip()
        if sev in counts:
            counts[sev] += 1

    sorted_findings = sorted(
        findings,
        key=lambda x: severity_order.get((x.get("severity") or "Info").strip(), 0),
        reverse=True,
    )
    top_findings = sorted_findings[:6]

    return render_template(
        "audit_report.html",
        report=report,
        data=data,
        view=view,
        counts=counts,
        top_findings=top_findings,
        help_section="audit",
    )


@bp.get("/audit/<int:report_id>.json")
def audit_report_json(report_id: int):
    guard = _require_auth()
    if guard is not None:
        return guard

    report = db.get_or_404(AuditReport, report_id)
    return Response(report.report_json, mimetype="application/json")


@bp.get("/audit/<int:report_id>.pdf")
def audit_report_pdf(report_id: int):
    guard = _require_auth()
    if guard is not None:
        return guard

    report = db.get_or_404(AuditReport, report_id)
    try:
        data = json.loads(report.report_json)
    except Exception:
        data = {"meta": {}, "findings": []}

    try:
        from reportlab.lib.pagesizes import A4  # type: ignore
        from reportlab.lib.units import cm  # type: ignore
        from reportlab.pdfgen import canvas  # type: ignore
    except Exception:
        flash("Dependência ausente para PDF. Rode: pip install -r requirements.txt")
        return redirect(url_for("main.audit_report", report_id=report.id))

    buffer = io.BytesIO()
    c = canvas.Canvas(buffer, pagesize=A4)
    width, height = A4

    x = 2 * cm
    y = height - 2 * cm
    line_h = 14

    def draw(text: str, bold: bool = False, size: int = 12):
        nonlocal y
        c.setFont("Helvetica-Bold" if bold else "Helvetica", size)
        c.drawString(x, y, (text or "")[:160])
        y -= line_h

    draw("Relatório de Auditoria", bold=True, size=16)
    draw(f"Alvo: {report.target}")
    draw(f"Base URL: {report.base_url}")
    draw(f"Modo: {report.mode} | Max páginas: {report.max_pages} | Timeout: {report.timeout_seconds}s")
    y -= 6

    meta = data.get("meta") or {}
    draw("Resumo", bold=True, size=13)
    draw(f"Status: {meta.get('status_code', '-')}")
    draw(f"Final URL: {meta.get('final_url', '-')}")
    draw(f"URLs crawleadas: {meta.get('crawled_urls', 0)}")
    if meta.get("justification"):
        draw("ROE/Justificativa: " + str(meta.get("justification"))[:120], size=10)
    y -= 6

    findings = data.get("findings") or []
    draw(f"Achados ({len(findings)})", bold=True, size=13)
    y -= 2

    for f in findings[:40]:
        if y < 3 * cm:
            c.showPage()
            y = height - 2 * cm
        sev = (f.get("severity") or "Info").strip()
        title = (f.get("title") or "").strip()
        desc = (f.get("description") or "").strip()
        rec = (f.get("recommendation") or "").strip()
        draw(f"[{sev}] {title}", bold=True, size=11)
        draw(desc, size=10)
        if rec:
            draw("Recomendação: " + rec, size=10)
        y -= 4

    c.showPage()
    c.save()
    pdf = buffer.getvalue()
    buffer.close()

    return Response(
        pdf,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=audit_{report.id}.pdf"},
    )


def _collect_urls_from_sitemap_xml(sitemap_xml: str) -> set[str]:
    urls = set(re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", sitemap_xml, flags=re.IGNORECASE))
    return {u.strip() for u in urls if u.strip()}


def _collect_sitemaps_from_robots(robots_text: str) -> set[str]:
    sitemaps: set[str] = set()
    for line in robots_text.splitlines():
        if line.lower().startswith("sitemap:"):
            value = line.split(":", 1)[1].strip()
            if value:
                sitemaps.add(value)
    return sitemaps


def _crawl_site(base_url: str, max_pages: int, timeout_seconds: int) -> set[str]:
    """Crawl simples de HTML: somente mesmo host, BFS, com limite de páginas."""

    visited: set[str] = set()
    queue: list[str] = [base_url]

    base_host = urlparse(base_url).netloc
    while queue and len(visited) < max_pages:
        current = queue.pop(0)
        if current in visited:
            continue

        try:
            html = _fetch_text(current, timeout_seconds=timeout_seconds)
        except Exception:
            visited.add(current)
            continue

        visited.add(current)
        for link in _extract_links(html, current):
            p = urlparse(link)
            if not p.scheme.startswith("http"):
                continue
            if p.netloc != base_host:
                continue
            normalized = f"{p.scheme}://{p.netloc}{p.path}"
            if p.query:
                normalized = normalized + "?" + p.query
            if normalized not in visited and normalized not in queue:
                queue.append(normalized)

    return visited


def _generate_dork_suggestions(base_url: str, urls: set[str]) -> list[dict]:
    parsed = urlparse(base_url)
    host = parsed.netloc
    domain = host[4:] if host.startswith("www.") else host

    def root_domain_from(hostname: str) -> str:
        parts = [p for p in hostname.split(".") if p]
        if len(parts) < 2:
            return hostname
        tld2 = {"com.br", "gov.br", "org.br", "net.br", "co.uk", "org.uk", "ac.uk", "com.au", "com.ar", "com.mx"}
        last2 = ".".join(parts[-2:])
        last3 = ".".join(parts[-3:])
        if last2 in tld2 and len(parts) >= 3:
            return last3
        if last3 in tld2 and len(parts) >= 4:
            return ".".join(parts[-4:])
        return last2

    root_domain = root_domain_from(domain)

    parsed_urls = [urlparse(u) for u in urls]
    paths = {(p.path or "") for p in parsed_urls}
    queries = {(p.query or "") for p in parsed_urls if p.query}
    path_lower = {p.lower() for p in paths}

    exts = {
        p.rsplit(".", 1)[-1].lower()
        for p in paths
        if "." in p and len(p.rsplit(".", 1)[-1]) <= 6
    }

    def any_path_contains(*needles: str) -> bool:
        return any(any(n in p for n in needles) for p in path_lower)

    has_admin = any_path_contains("/admin", "admin/", "wp-admin", "phpmyadmin")
    has_login = any_path_contains("/login", "/signin", "/auth", "/sso")
    has_api = any(p.startswith("/api") or "/api/" in p for p in path_lower)
    has_graphql = any_path_contains("/graphql")
    has_swagger = any_path_contains("/swagger", "/openapi", "/api-docs", "/swagger-ui")
    has_actuator = any_path_contains("/actuator")
    has_wp = any_path_contains("/wp-content", "/wp-includes", "/wp-login", "/wp-admin")
    has_drupal = any_path_contains("/sites/default", "/user/login", "/core/")
    has_joomla = any_path_contains("/administrator/index.php")
    has_git = any_path_contains("/.git")
    has_ci = any_path_contains("/jenkins", "/gitlab", "/github", "/teamcity", "/bamboo")
    has_kibana = any_path_contains("/app/kibana", "/kibana")
    has_grafana = any_path_contains("/grafana")

    param_names: set[str] = set()
    for q in queries:
        for part in q.split("&"):
            name = part.split("=", 1)[0].strip()
            if name:
                param_names.add(name)

    org_terms: set[str] = {root_domain, domain}
    if "." in root_domain:
        org_terms.add(root_domain.split(".", 1)[0])

    suggestions: list[dict] = []

    def add(
        title: str,
        query_text: str,
        purpose: str,
        category: str,
        status: str = "Rascunho",
        engine: str = "google",
        score: int = 10,
    ):
        suggestions.append(
            {
                "title": title,
                "query_text": query_text,
                "purpose": purpose,
                "category": category,
                "status": status,
                "engine": engine,
                "score": score,
            }
        )

    # Google (cirúrgico e genérico)
    add(
        "Inventário (site)",
        f"site:{domain}",
        "Mapear presença pública do domínio.",
        "Inventário",
        engine="google",
        score=50,
    )
    add(
        "Subdomínios (host)",
        f"site:*.{root_domain} -site:www.{root_domain}",
        "Descobrir subdomínios indexados.",
        "Inventário",
        engine="google",
        score=45,
    )

    if has_admin:
        add(
            "Painéis/áreas administrativas",
            f"site:{domain} (inurl:admin OR inurl:dashboard OR inurl:console)",
            "Identificar painéis administrativos e consoles.",
            "Exposição",
            engine="google",
            score=90,
        )
    if has_login:
        add(
            "Pontos de autenticação",
            f"site:{domain} (inurl:login OR inurl:signin OR inurl:auth OR inurl:sso)",
            "Identificar endpoints de login/autenticação.",
            "Inventário",
            engine="google",
            score=70,
        )
    if has_api:
        add(
            "Endpoints de API",
            f"site:{domain} (inurl:/api OR inurl:api OR inurl:v1 OR inurl:v2)",
            "Descobrir endpoints e versões de API.",
            "Inventário",
            engine="google",
            score=85,
        )
    if has_graphql:
        add(
            "GraphQL",
            f"site:{domain} inurl:graphql",
            "Identificar endpoints GraphQL expostos.",
            "Inventário",
            engine="google",
            score=80,
        )
    if has_swagger:
        add(
            "Swagger/OpenAPI",
            f"site:{domain} (inurl:swagger OR inurl:openapi OR inurl:api-docs OR inurl:swagger-ui)",
            "Encontrar documentação e consoles de API.",
            "Exposição",
            engine="google",
            score=80,
        )
    if has_actuator:
        add(
            "Spring Boot Actuator",
            f"site:{domain} inurl:actuator",
            "Identificar endpoints Actuator potencialmente sensíveis.",
            "Exposição",
            engine="google",
            score=95,
        )

    if has_wp:
        add(
            "WordPress (admin/login)",
            f"site:{domain} (inurl:wp-admin OR inurl:wp-login.php)",
            "Identificar superfície WordPress (admin/login).",
            "Inventário",
            engine="google",
            score=75,
        )
    if has_drupal:
        add(
            "Drupal",
            f"site:{domain} (inurl:/user/login OR inurl:/sites/default)",
            "Identificar páginas associadas a Drupal.",
            "Inventário",
            engine="google",
            score=65,
        )
    if has_joomla:
        add(
            "Joomla",
            f"site:{domain} inurl:/administrator/index.php",
            "Identificar superfície Joomla.",
            "Inventário",
            engine="google",
            score=65,
        )
    if has_git:
        add(
            "Exposição .git",
            f"site:{domain} inurl:.git",
            "Detectar possíveis exposições de repositório .git.",
            "Exposição",
            engine="google",
            score=100,
        )
    if has_ci:
        add(
            "Portais CI/CD",
            f"site:{domain} (inurl:jenkins OR inurl:gitlab OR inurl:teamcity OR inurl:bamboo)",
            "Identificar superfícies de CI/CD.",
            "Exposição",
            engine="google",
            score=75,
        )
    if has_kibana:
        add(
            "Kibana",
            f"site:{domain} (inurl:kibana OR inurl:/app/kibana)",
            "Identificar consoles Kibana.",
            "Exposição",
            engine="google",
            score=75,
        )
    if has_grafana:
        add(
            "Grafana",
            f"site:{domain} inurl:grafana",
            "Identificar consoles Grafana.",
            "Exposição",
            engine="google",
            score=75,
        )

    # Extensões observadas + extensões clássicas
    interesting = {"sql", "zip", "gz", "tgz", "bak", "old", "env", "log", "txt", "csv", "json", "yml", "yaml", "pdf", "doc", "docx", "xls", "xlsx", "pem", "key"}
    ext_candidates = [e for e in sorted(exts | interesting) if e in interesting]
    if ext_candidates:
        ext_query = " OR ".join([f"ext:{e}" for e in ext_candidates[:10]])
        add(
            "Arquivos por extensão (sensíveis)",
            f"site:{domain} ({ext_query})",
            "Buscar arquivos que frequentemente expõem dados/segredos.",
            "Exposição",
            engine="google",
            score=80,
        )

    # Parâmetros mais cirúrgicos (limite)
    param_hot = {"redirect", "return", "next", "url", "file", "path", "download", "id", "q", "query", "search", "token"}
    ranked_params = sorted(param_names, key=lambda x: (0 if x.lower() in param_hot else 1, x.lower()))
    for name in ranked_params[:10]:
        add(
            f"Parâmetro '{name}'",
            f"site:{domain} inurl:\"{name}=\"",
            "Mapear superfícies de input e parâmetros potencialmente perigosos.",
            "Inventário",
            engine="google",
            score=60 if name.lower() in param_hot else 35,
        )

    # GitHub / GitLab (strings de busca mais ecléticas)
    secret_terms = "(password OR passwd OR secret OR api_key OR apikey OR token OR bearer OR authorization OR private_key OR client_secret)"
    for term in sorted(org_terms):
        add(
            f"Vazamentos no GitHub ({term})",
            f"\"{term}\" {secret_terms}",
            "Procurar credenciais/segredos associados ao alvo em código público.",
            "Exposição",
            engine="github",
            score=70,
        )
        add(
            f"Vazamentos no GitLab ({term})",
            f"\"{term}\" {secret_terms}",
            "Procurar credenciais/segredos associados ao alvo em repositórios.",
            "Exposição",
            engine="gitlab",
            score=65,
        )

    # Shodan / Censys (consultas pragmáticas)
    add(
        "Shodan: hostname",
        f"hostname:{domain}",
        "Identificar serviços expostos associados ao hostname.",
        "Inventário",
        engine="shodan",
        score=55,
    )
    add(
        "Shodan: org (heurístico)",
        f"org:\"{root_domain.split('.', 1)[0]}\"",
        "Agrupar hosts por organização (heurístico; pode exigir ajuste manual).",
        "Inventário",
        engine="shodan",
        score=25,
    )
    add(
        "Censys: certificados (CN/SAN)",
        f"services.tls.certificates.leaf_data.subject.common_name:{domain}",
        "Descobrir serviços via CN/SAN em certificados TLS.",
        "Inventário",
        engine="censys",
        score=55,
    )

    # Dedup + ordenação por score + limite
    seen = set()
    unique: list[dict] = []
    for s in suggestions:
        key = (s["engine"], s["query_text"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(s)

    unique.sort(key=lambda x: int(x.get("score") or 0), reverse=True)
    trimmed = unique[:60]
    for s in trimmed:
        s.pop("score", None)
    return trimmed


@bp.route("/dorks/import/site", methods=["GET", "POST"])
def dorks_import_site():
    guard = _require_auth()
    if guard is not None:
        return guard

    if request.method == "POST":
        base_url = _normalize_base_url(request.form.get("base_url") or "")
        if not base_url:
            flash("Informe uma URL válida.")
            return redirect(url_for("main.dorks_import_site"))

        max_pages = _safe_int(request.form.get("max_pages") or "", default=80, min_value=10, max_value=500)
        timeout_seconds = _safe_int(request.form.get("timeout_seconds") or "", default=10, min_value=3, max_value=30)

        try:
            import requests  # noqa: F401
            from bs4 import BeautifulSoup  # noqa: F401
        except Exception:
            flash("Dependências ausentes. Rode: pip install -r requirements.txt")
            return redirect(url_for("main.dorks_import_site"))

        urls: set[str] = set()
        # robots + sitemap
        try:
            robots = _fetch_text(urljoin(base_url, "/robots.txt"), timeout_seconds=timeout_seconds)
            sitemap_urls = _collect_sitemaps_from_robots(robots)
        except Exception:
            sitemap_urls = set()

        if not sitemap_urls:
            sitemap_urls.add(urljoin(base_url, "/sitemap.xml"))

        for sm in sorted(sitemap_urls):
            try:
                xml = _fetch_text(sm, timeout_seconds=timeout_seconds)
                urls |= _collect_urls_from_sitemap_xml(xml)
            except Exception:
                continue

        # crawl html
        urls |= _crawl_site(base_url, max_pages=max_pages, timeout_seconds=timeout_seconds)

        suggestions = _generate_dork_suggestions(base_url, urls)
        session["dorks_import_site_base_url"] = base_url
        session["dorks_import_site_suggestions"] = json.dumps(suggestions, ensure_ascii=False)
        return redirect(url_for("main.dorks_import_site_review"))

    return render_template("dorks_import_site.html", help_section="dorks")


@bp.get("/dorks/import/site/review")
def dorks_import_site_review():
    guard = _require_auth()
    if guard is not None:
        return guard

    base_url = session.get("dorks_import_site_base_url") or ""
    raw = session.get("dorks_import_site_suggestions") or "[]"
    try:
        suggestions = json.loads(raw)
    except Exception:
        suggestions = []

    return render_template(
        "dorks_import_site_review.html",
        base_url=base_url,
        suggestions=suggestions,
        help_section="dorks",
    )


@bp.post("/dorks/import/site/commit")
def dorks_import_site_commit():
    guard = _require_auth()
    if guard is not None:
        return guard

    raw = session.get("dorks_import_site_suggestions") or "[]"
    try:
        suggestions = json.loads(raw)
    except Exception:
        suggestions = []

    selected = set(request.form.getlist("selected"))
    imported = 0
    skipped = 0

    for i, s in enumerate(suggestions):
        if str(i) not in selected:
            continue

        title = (s.get("title") or "").strip()
        query_text = (s.get("query_text") or "").strip()
        purpose = (s.get("purpose") or "").strip() or None
        category_name = (s.get("category") or "").strip()
        status = (s.get("status") or "Rascunho").strip() or "Rascunho"
        tags = (s.get("engine") or "").strip() or None

        if not title or not query_text:
            skipped += 1
            continue

        category_id = None
        if category_name:
            cat = DorkCategory.query.filter_by(name=category_name).first()
            if cat is None:
                cat = DorkCategory(name=category_name, description=None)
                db.session.add(cat)
                db.session.flush()
            category_id = cat.id

        exists = (
            db.session.query(Dork)
            .filter(Dork.title == title)
            .filter(Dork.query_text == query_text)
            .first()
        )
        if exists is not None:
            skipped += 1
            continue

        dork = Dork(
            title=title,
            query_text=query_text,
            purpose=purpose,
            tags=tags,
            notes=None,
            status=status,
            category_id=category_id,
            engagement_id=None,
        )
        db.session.add(dork)
        imported += 1

    db.session.commit()
    flash(f"Sugestões salvas: {imported} importados, {skipped} ignorados.")
    return redirect(url_for("main.dorks"))


@bp.route("/dorks/<int:dork_id>/edit", methods=["GET", "POST"])
def dork_edit(dork_id: int):
    guard = _require_auth()
    if guard is not None:
        return guard

    dork = db.get_or_404(Dork, dork_id)
    categories = DorkCategory.query.order_by(DorkCategory.name.asc()).all()
    engagements = Engagement.query.order_by(Engagement.created_at.desc()).all()

    if request.method == "POST":
        dork.title = (request.form.get("title") or "").strip()
        query_text = (request.form.get("query") or "").strip()
        dork.purpose = (request.form.get("purpose") or "").strip() or None
        if not dork.title or not query_text:
            flash("Título e query são obrigatórios.")
        else:
            category_id = request.form.get("category_id")
            engagement_id = request.form.get("engagement_id")
            dork.query_text = query_text
            dork.tags = (request.form.get("tags") or "").strip() or None
            dork.notes = (request.form.get("notes") or "").strip() or None
            dork.status = (request.form.get("status") or "Rascunho").strip() or "Rascunho"
            dork.category_id = int(category_id) if category_id else None
            dork.engagement_id = int(engagement_id) if engagement_id else None
            db.session.commit()
            return redirect(url_for("main.dorks"))

    return render_template(
        "dork_edit.html",
        dork=dork,
        categories=categories,
        engagements=engagements,
        help_section="dorks",
    )


@bp.post("/dorks/<int:dork_id>/delete")
def dork_delete(dork_id: int):
    guard = _require_auth()
    if guard is not None:
        return guard

    dork = db.get_or_404(Dork, dork_id)
    db.session.delete(dork)
    db.session.commit()
    return redirect(url_for("main.dorks"))


@bp.post("/dorks/<int:dork_id>/clone")
def dork_clone(dork_id: int):
    guard = _require_auth()
    if guard is not None:
        return guard

    dork = db.get_or_404(Dork, dork_id)
    clone = Dork(
        title=f"{dork.title} (cópia)",
        query_text=dork.query_text,
        purpose=dork.purpose,
        tags=dork.tags,
        notes=dork.notes,
        status="Rascunho",
        category_id=dork.category_id,
        engagement_id=dork.engagement_id,
    )
    db.session.add(clone)
    db.session.commit()
    return redirect(url_for("main.dorks"))


def _render_template_string(template_text: str, values: dict) -> str:
    rendered = template_text
    for key, value in values.items():
        rendered = rendered.replace(f"{{{{{key}}}}}", value)
        rendered = rendered.replace(f"{{{{ {key} }}}}", value)
    return rendered


@bp.route("/dorks/templates", methods=["GET", "POST"])
def dork_templates():
    guard = _require_auth()
    if guard is not None:
        return guard

    if request.method == "POST":
        title = (request.form.get("title") or "").strip()
        template = (request.form.get("template") or "").strip()
        if not title or not template:
            flash("Título e template são obrigatórios.")
        else:
            t = DorkTemplate(
                title=title,
                template=template,
                placeholders=(request.form.get("placeholders") or "").strip() or None,
                notes=request.form.get("notes") or None,
            )
            db.session.add(t)
            db.session.commit()
            return redirect(url_for("main.dork_templates"))

    items = DorkTemplate.query.order_by(DorkTemplate.created_at.desc()).all()
    return render_template("dork_templates.html", items=items, help_section="templates")


@bp.route("/dorks/templates/<int:template_id>", methods=["GET", "POST"])
def dork_template_use(template_id: int):
    guard = _require_auth()
    if guard is not None:
        return guard

    t = DorkTemplate.query.get_or_404(template_id)
    placeholders = [p.strip() for p in (t.placeholders or "").split(",") if p.strip()]

    rendered = None
    values = {}
    if request.method == "POST":
        for p in placeholders:
            values[p] = (request.form.get(p) or "").strip()

        rendered = _render_template_string(t.template, values)

    return render_template(
        "dork_template_use.html",
        t=t,
        placeholders=placeholders,
        rendered=rendered,
        values=values,
        help_section="template_use",
    )


@bp.post("/dorks/templates/<int:template_id>/delete")
def dork_template_delete(template_id: int):
    guard = _require_auth()
    if guard is not None:
        return guard

    t = DorkTemplate.query.get_or_404(template_id)
    db.session.delete(t)
    db.session.commit()
    return redirect(url_for("main.dork_templates"))
