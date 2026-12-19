"""Однопользовательский HTTP-адаптер. Облачные ключи действуют только для одного запроса."""
from dataclasses import asdict, replace
import os
from pathlib import Path
from secrets import compare_digest
from threading import Lock


from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Security
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.security import APIKeyHeader, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator
from importlib.resources import files

from cloud_audit import __version__
from cloud_audit.configuration.dotenv import load_environment
from cloud_audit.configuration.environment import load_scan_settings, load_settings
from cloud_audit.errors import AuditError, ConfigurationError
from cloud_audit.models.history import HistoryQuery
from cloud_audit.configuration.profiles import load_profiles
from cloud_audit.providers.external import ExternalInspector
from cloud_audit.providers.s3 import S3Provider
from cloud_audit.reports.formatting import render_markdown
from cloud_audit.reports.remediation import advice_for, bucket_advice
from cloud_audit.rules.engine import RuleEngine
from cloud_audit.rules.registry import default_rules
from cloud_audit.services.audit import SecurityAuditService
from cloud_audit.services.history import AuditHistoryService
from cloud_audit.services.scanning import ScanService
from cloud_audit.services.snapshots import SnapshotService
from cloud_audit.storage.scans import JsonScanRepository
from cloud_audit.storage.snapshots import JsonSnapshotRepository
from cloud_audit.storage.sqlite import SqliteReportRepository
from cloud_audit.storage.state import LocalStateStorage


class Credentials(BaseModel):
    """Пара S3 только для внутреннего этапа."""
    model_config = ConfigDict(extra='forbid')
    access_key_id: SecretStr = Field(min_length=1, max_length=256)
    secret_access_key: SecretStr = Field(min_length=1, max_length=512)


class ScanRequest(BaseModel):
    """Без credentials выполняется только внешняя проверка. Укажите разрешённые имена из GET /buckets."""
    model_config = ConfigDict(extra='forbid', strict=True, json_schema_extra={
        'example': {'buckets': ['coursework-private'], 'max_objects': 5}})
    provider: str = Field(default='vk_cloud', min_length=1, max_length=63)
    region: str | None = None
    buckets: list[str] = Field(min_length=1, max_length=10)
    credentials: Credentials | None = None
    external_only: bool | None = None
    max_objects: int = Field(default=20, ge=1, le=20)

    @model_validator(mode='after')
    def validate_scope(self):
        """Не допускает повторы, неявное понижение режима и непечатаемые ключи."""
        if len(set(self.buckets)) != len(self.buckets):
            raise ValueError('Duplicate targets')
        if self.external_only is not None and self.external_only == bool(self.credentials):
            raise ValueError('Inconsistent mode')
        if self.credentials:
            for field in (self.credentials.access_key_id, self.credentials.secret_access_key):
                value = field.get_secret_value()
                if not value.isascii() or not value.isprintable() or ' ' in value:
                    raise ValueError('Invalid credentials')
        return self


class Comparison(BaseModel):
    """ID двух внутренних отчётов в хронологическом порядке."""
    model_config = ConfigDict(extra='forbid')
    before_id: str = Field(pattern='^[0-9a-f]{32}$')
    after_id: str = Field(pattern='^[0-9a-f]{32}$')


def create_app(environment=None):
    """Создаёт приложение с отдельным состоянием и обязательной конфигурацией доступа."""
    env = load_environment(os.environ, Path('.env.api')) if environment is None else environment
    key = env.get('CLOUD_AUDIT_API_KEY', '')
    profiles = load_profiles(env)
    if len(key) < 32 or not key.isascii() or not key.isprintable() or ' ' in key:
        raise ConfigurationError('Set CLOUD_AUDIT_API_KEY (32+ printable ASCII characters without spaces)')
    root = load_settings(env).state_dir / 'api'
    LocalStateStorage(root).prepare()
    data = root / 'data'
    reports = SqliteReportRepository(data / 'audit.sqlite3')
    runs = JsonScanRepository(data / 'scans')
    snapshots = JsonSnapshotRepository(data / 'snapshots')
    history = AuditHistoryService(reports)
    busy = Lock()
    app = FastAPI(title='Cloud Audit', version=__version__, docs_url=None, redoc_url=None)
    app.mount('/assets', StaticFiles(directory=files('fastapi_offline') / 'static'), name='assets')

    @app.get('/docs', include_in_schema=False)
    def docs():
        """Локальный Swagger без передачи схемы внешнему валидатору."""
        return get_swagger_ui_html(openapi_url='/openapi.json', title='Cloud Audit',
            swagger_js_url='/assets/swagger-ui-bundle.js', swagger_css_url='/assets/swagger-ui.css',
            swagger_favicon_url='/assets/favicon.png',
            swagger_ui_parameters={'validatorUrl': None, 'persistAuthorization': False})

    @app.get('/health')
    def health():
        """Состояние процесса без обращения к облаку."""
        return {'status': 'ok', 'version': __version__}

    @app.exception_handler(RequestValidationError)
    async def invalid(request, error):
        """Стандартные ошибки валидации могут включать исходное тело запроса."""
        return JSONResponse({'detail': 'Invalid parameters or credentials mode'}, status_code=422)

    @app.exception_handler(AuditError)
    async def missing(request, error):
        """Скрывает внутренние пути и подробности ошибок хранилища."""
        return JSONResponse({'detail': 'Report unavailable'}, status_code=404)

    def authorize(request: Request, token=Security(APIKeyHeader(name='X-API-Key', auto_error=False)),
                  bearer=Security(HTTPBearer(auto_error=False))):
        """Принимает один из двух заголовков и отклоняет неоднозначные запросы."""
        count = len(request.headers.getlist('authorization')) + len(request.headers.getlist('x-api-key'))
        supplied = bearer.credentials if bearer else token
        if count != 1 or not supplied or not compare_digest(supplied.encode(), key.encode()):
            raise HTTPException(401, 'Invalid API key', headers={'WWW-Authenticate': 'Bearer'})

    router = APIRouter(dependencies=[Depends(authorize)])

    def profile_for(name):
        """Запрещает неизвестные подключения до создания SDK-клиентов."""
        if name not in profiles:
            raise HTTPException(403, 'Provider outside allowed scope')
        return profiles[name]

    @router.get('/providers')
    def providers():
        """Доверенные S3-подключения. Список задаёт администратор."""
        return [dict(provider=name, endpoint=p.endpoint, region=p.region, addressing_style=p.addressing_style)
                for name, p in profiles.items()]

    @router.get('/buckets')
    def buckets(provider: str = 'vk_cloud'):
        """Список разрешений выбранного профиля без запроса ListBuckets."""
        return list(profile_for(provider).targets)

    @router.get('/rules')
    def rules():
        """Правила внутреннего аудита."""
        return [rule.id for rule in default_rules()]

    def view(run):
        """Сохраняет структуру CLI и добавляет счётчик подтверждённых нарушений без дублей этапов."""
        data = asdict(run)
        violations = set()
        for row in data['buckets']:
            rid = row['internal_report_id']
            internal = [asdict(f) for f in reports.get(rid).results] if rid else []
            row['advice'] = bucket_advice(row, internal)
            violations.update((row['bucket'], f['rule_id']) for f in (*row['external_findings'], *internal)
                              if f['status'] == 'confirmed_violation')
        return dict(data, incomplete=run.incomplete,
                    summary={'buckets_checked': len(run.buckets), 'violations': len(violations)})

    @router.post('/scans')
    def scan(body: ScanRequest):
        """Синхронный аудит. В buckets[].advice указаны проблемы и способы исправления. Сохраните id сводки и internal_report_id каждого внутреннего отчёта."""
        profile = profile_for(body.provider)
        allowed = profile.targets
        if body.region is not None and body.region != profile.region:
            raise HTTPException(422, 'Region differs from configured profile')
        if not set(body.buckets) <= allowed.keys():
            raise HTTPException(403, 'Bucket outside allowed scope')
        if not busy.acquire(blocking=False):
            raise HTTPException(429, 'Scan already running')
        try:
            config = {'CLOUD_AUDIT_S3_REGION': profile.region, 'CLOUD_AUDIT_S3_ENDPOINT_URL': profile.endpoint}
            if body.credentials:
                config.update(AWS_ACCESS_KEY_ID=body.credentials.access_key_id.get_secret_value(),
                              AWS_SECRET_ACCESS_KEY=body.credentials.secret_access_key.get_secret_value())
            settings, signed = load_scan_settings(config)
            settings = replace(settings, addressing_style=profile.addressing_style)
            provider = S3Provider.from_settings(settings) if signed else None
            inspector = ExternalInspector.from_settings(settings)
            service = ScanService(inspector, runs, provider,
                SnapshotService(provider, snapshots) if signed else None,
                SecurityAuditService(RuleEngine(default_rules()), reports) if signed else None)
            return view(service.run(tuple(allowed[name] for name in body.buckets),
                                    max_objects=body.max_objects, external_only=not signed))
        except Exception:
            # Не передавать исключения SDK или секреты серверному обработчику и в журнал.
            raise HTTPException(500, 'Scan failed') from None
        finally:
            busy.release()

    @router.get('/scans/{scan_id}')
    def saved(scan_id: str):
        """Сводка с результатами внешней проверки и ссылками на внутренние отчёты."""
        return view(runs.get(scan_id))

    @router.get('/reports/{report_id}')
    def report(report_id: str):
        """Полный внутренний отчёт по internal_report_id."""
        data = asdict(reports.get(report_id))
        for finding in data['results']:
            guidance = advice_for(finding['rule_id'], finding['status'])
            if guidance:
                finding['advice'] = guidance
        return data

    @router.get('/reports/{report_id}/markdown', response_class=PlainTextResponse)
    def markdown(report_id: str):
        """Внутренний отчёт в Markdown."""
        return render_markdown(report(report_id))

    @router.get('/history')
    def page(limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0, le=1000000)):
        """История внутренних аудитов."""
        return asdict(history.history(HistoryQuery(limit=limit, offset=offset)))

    @router.post('/reports/compare')
    def compare(body: Comparison):
        """Сравнение двух внутренних отчётов."""
        return asdict(history.compare(body.before_id, body.after_id))

    app.include_router(router)
    return app
