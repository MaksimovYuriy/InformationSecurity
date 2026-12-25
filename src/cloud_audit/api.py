"""Однопользовательский HTTP-адаптер. Облачные ключи действуют только для одного запроса."""
import os
from dataclasses import asdict, replace
from importlib.resources import files
from pathlib import Path
from secrets import compare_digest
from threading import Lock

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Security
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.security import APIKeyHeader, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator

from cloud_audit import __version__, openapi as docs_api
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
    access_key_id: SecretStr = Field(min_length=1, max_length=256, description='Идентификатор ключа доступа S3. Не используйте здесь токен Cloud Audit.')
    secret_access_key: SecretStr = Field(min_length=1, max_length=512, description='Секрет S3 из той же пары. Оба значения должны состоять из печатных ASCII-символов без пробелов.')


class ScanRequest(BaseModel):
    """Без credentials выполняется только внешняя проверка. Укажите разрешённые имена из GET /buckets."""
    model_config = ConfigDict(extra='forbid', strict=True)
    provider: str = Field(default='vk_cloud', min_length=1, max_length=63,
                          description='Имя настроенного профиля из GET /providers. Произвольный endpoint не принимается.')
    region: str | None = Field(None, description='Регион подписи. При пропуске берётся из профиля. При передаче должен совпасть с ним.')
    buckets: list[str] = Field(min_length=1, max_length=10, json_schema_extra={'uniqueItems': True},
                               description='От 1 до 10 разных имён из GET /buckets выбранного профиля. Проверяются последовательно.')
    credentials: Credentials | None = Field(None, description='Полная пара S3 только на время запроса. Для внешнего режима пропустите поле.')
    external_only: bool | None = Field(None, description='true требует отсутствия ключей, false требует оба ключа. При пропуске или null режим определяется по credentials.')
    max_objects: int = Field(default=20, ge=1, le=20, description='Предел числа объектов на каждый бакет. При ограничении охвата проверьте limitations.')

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
    before_id: str = Field(description='ID внутреннего отчёта до изменения настроек. ' + docs_api.ID_FORMAT, pattern='^[0-9a-f]{32}$')
    after_id: str = Field(description='ID свежего внутреннего отчёта после изменения настроек. ' + docs_api.ID_FORMAT, pattern='^[0-9a-f]{32}$')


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
    app = FastAPI(title='Cloud Audit', version=__version__, docs_url=None, redoc_url=None,
                  description=docs_api.INTRO, openapi_tags=docs_api.TAGS)
    app.mount('/assets', StaticFiles(directory=files('fastapi_offline') / 'static'), name='assets')

    @app.get('/docs', include_in_schema=False)
    def docs():
        """Локальный Swagger без передачи схемы внешнему валидатору."""
        return get_swagger_ui_html(openapi_url='/openapi.json', title='Cloud Audit',
            swagger_js_url='/assets/swagger-ui-bundle.js', swagger_css_url='/assets/swagger-ui.css',
            swagger_favicon_url='/assets/favicon.png',
            swagger_ui_parameters={'validatorUrl': None, 'persistAuthorization': False,
                                   'filter': True, 'displayRequestDuration': True, 'defaultModelsExpandDepth': 0})

    @app.get('/health', **docs_api.HEALTH)
    def health():
        """Проверяет доступность процесса и показывает версию. Токен не требуется.
        Не проверяет соединение с S3, правильность ключей или состояние конкретного бакета."""
        return {'status': 'ok', 'version': __version__}

    @app.exception_handler(RequestValidationError)
    async def invalid(request, error):
        """Стандартные ошибки валидации могут включать исходное тело запроса."""
        return JSONResponse({'detail': 'Invalid parameters or credentials mode'}, status_code=422)

    @app.exception_handler(AuditError)
    async def missing(request, error):
        """Скрывает внутренние пути и подробности ошибок хранилища."""
        return JSONResponse({'detail': 'Report unavailable'}, status_code=404)

    def authorize(request: Request, token=Security(APIKeyHeader(name='X-API-Key', auto_error=False,
                  description='Вставьте токен службы без префикса. Оставьте HTTPBearer пустым.')),
                  bearer=Security(HTTPBearer(auto_error=False,
                  description='Вставьте только токен службы. Swagger добавит Bearer. Оставьте APIKeyHeader пустым.'))):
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

    @router.get('/providers', **docs_api.PROVIDERS)
    def providers():
        """Возвращает профили, которые администратор разрешил на этом сервере.
        Скопируйте значение `provider` в запросы **GET /buckets** и **POST /scans**.
        `region` используется для подписи S3. Наличие профиля не означает, что соединение уже проверено."""
        return [dict(provider=name, endpoint=p.endpoint, region=p.region, addressing_style=p.addressing_style)
                for name, p in profiles.items()]

    @router.get('/buckets', **docs_api.BUCKETS)
    def buckets(provider: docs_api.ProviderName = 'vk_cloud'):
        """Показывает разрешённые имена из конфигурации сервера без обращения к S3.
        Наличие имени в ответе не подтверждает существование бакета или права ваших ключей.
        Используйте один и тот же `provider` для получения списка и запуска аудита."""
        return list(profile_for(provider).targets)

    @router.get('/rules', **docs_api.RULES)
    def rules():
        """Показывает правила в порядке выполнения. Полный аудит применяет все восемь правил.

        | Идентификатор | Что проверяется |
        |---|---|
        | `bucket-versioning-enabled` | Сохранение версий объектов |
        | `anonymous-read` | Чтение объектов без подписи |
        | `anonymous-list` | Получение списка без подписи |
        | `anonymous-write` | Разрешения на анонимную запись |
        | `anonymous-delete` | Разрешения на анонимное удаление |
        | `unapproved-external-access` | Явный доступ несогласованных внешних получателей |
        | `excess-explicit-permissions` | Явные права сверх необходимых |
        | `bucket-acl-disabled` | Отключены ли списки доступа ACL |

        Внешний этап проверяет только список и чтение объектов. Права на запись и удаление оцениваются во внутреннем аудите по политикам и ACL без изменения объектов."""
        return [rule.id for rule in default_rules()]

    def view(run):
        """Оставляет в HTTP-сводке внешние проверки списка и чтения и считает нарушения без дублей этапов."""
        data = asdict(run)
        violations = set()
        for row in data['buckets']:
            row['external_findings'] = [f for f in row['external_findings']
                                        if f['rule_id'] in ('anonymous-list', 'anonymous-read')]
            if row['external'] is not None:
                row['external']['probes'] = [p for p in row['external']['probes']
                                             if p['operation'] in ('list', 'read')]
            rid = row['internal_report_id']
            internal = [asdict(f) for f in reports.get(rid).results] if rid else []
            row['advice'] = bucket_advice(row, internal)
            violations.update((row['bucket'], f['rule_id']) for f in (*row['external_findings'], *internal)
                              if f['status'] == 'confirmed_violation')
        return dict(data, incomplete=run.incomplete,
                    summary={'buckets_checked': len(run.buckets), 'violations': len(violations)})

    @router.post('/scans', **docs_api.SCAN)
    def scan(body: ScanRequest = docs_api.SCAN_BODY):
        """Проверяет бакеты синхронно и возвращает готовую сводку. Одновременно доступен один запуск на процесс.

        | Поле тела запроса | Значение и ограничения |
        |---|---|
        | `provider` | Имя из GET /providers. По умолчанию vk_cloud |
        | `region` | Необязательная проверка совпадения с регионом подписи профиля |
        | `buckets` | Обязательно от 1 до 10 уникальных имён одного профиля |
        | `max_objects` | От 1 до 20 на каждый бакет. По умолчанию 20 |
        | `external_only` | true без ключей, false с ключами. Без этого поля режим выбирается автоматически |
        | `credentials` | Для полного аудита нужны оба поля S3 — access_key_id и secret_access_key |

        - **Без ключей** выполняются анонимное перечисление и чтение первого байта найденных объектов.
        - **С ключами** добавляются подписанный сбор настроек, проверка найденных ключей без подписи и внутренний аудит.
          Запрет анонимного перечисления не исключает чтение отдельных объектов.
        - Один бакет вне разрешённого списка отклоняет весь запрос до обращения к S3.
          Отказ самого S3 отражается в результатах соответствующего этапа.

        Сохраните `id` для **GET /scans/{scan_id}**. В каждом элементе `buckets` проверьте
        `external_status`, `internal_status`, `errors`, `limitations` и `advice`.
        Для подробного отчёта нужен `internal_report_id`. При пропуске или сбое внутреннего этапа он равен null.
        `authenticated` обозначает выбор подписанного этапа, а не успешную проверку ключей."""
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

    @router.get('/scans/{scan_id}', **docs_api.SAVED)
    def saved(scan_id: docs_api.ScanId):
        """Читает данные сохранённого запуска без новых запросов к S3. Подходит и для чисто внешних проверок.

        - `summary.violations` учитывает подтверждённые нарушения один раз на бакет и правило.
          Три доступных файла могут дать одно нарушение.
        - `external.probes` показывает фактические ответы. Например, 206 при чтении диапазона означает
          успешное чтение части объекта, 403 — отказ для этого запроса. `not_tested` означает пропуск операции.
        - `advice` содержит описание, предлагаемые действия и способ проверки. Потенциальные риски
          тоже получают подсказки. Для подтверждённого чтения `objects` перечисляет доступные ключи.

        Чтобы подтвердить исправление, выполните новый аудит."""
        return view(runs.get(scan_id))

    @router.get('/reports/{report_id}', **docs_api.REPORT)
    def report(report_id: docs_api.ReportId):
        """Принимает внутренний ID из сводки или истории. Показывает `results` с доказательствами, риском и рекомендациями.

        | Статус | Интерпретация |
        |---|---|
        | `confirmed_violation` | Есть доказательство нарушения по правилу |
        | `potential_risk` | Есть риск, для уточнения проверьте условия и разрешения |
        | `passed` | В проверенной области проблема не обнаружена |
        | `insufficient_data` | Не хватает данных для вывода |
        | `not_applicable` | Правило неприменимо к выбранному охвату |

        `risk.score` — порядковая оценка до 9, null при нехватке данных.
        В `advice` указаны проблема, способ исправления и проверка результата.
        `collection_status` описывает полноту сбора, `evaluation_status` — полноту оценки.
        Для определения хранилища смотрите `resource_namespace`, поле `mode` исторически сохраняет значение vk."""
        data = asdict(reports.get(report_id))
        for finding in data['results']:
            guidance = advice_for(finding['rule_id'], finding['status'])
            if guidance:
                finding['advice'] = guidance
        return data

    @router.get('/reports/{report_id}/markdown', response_class=PlainTextResponse, **docs_api.MARKDOWN)
    def markdown(report_id: docs_api.ReportId):
        """Возвращает тот же внутренний отчёт как исходный текст Markdown с доказательствами и подсказками.
        Сохраните тело ответа в файл с расширением .md. Перед публикацией проверьте имена ресурсов и сведения о правах.
        Пример ниже показывает фрагмент документа."""
        return render_markdown(report(report_id))

    @router.get('/history', **docs_api.HISTORY)
    def page(limit: docs_api.PageSize = 50, offset: docs_api.PageOffset = 0):
        """Возвращает внутренние аудиты от новых к старым по времени наблюдения или записи.
        Внешние запуски без внутреннего отчёта здесь не перечисляются. Читайте их через **GET /scans/{scan_id}**.

        `entries[].id` используйте для чтения отчёта. У неудачного запуска может не быть отчёта.
        `total` — число записей до разбиения на страницы. Для следующей страницы увеличьте offset на limit."""
        return asdict(history.history(HistoryQuery(limit=limit, offset=offset)))

    @router.post('/reports/compare', **docs_api.COMPARE)
    def compare(body: Comparison = docs_api.COMPARE_BODY):
        """Передайте два внутренних ID в хронологическом порядке. Сравнение использует сохранённые результаты без обращения к S3.
        Сначала проверьте `comparable` и `reasons`. Другой бакет, endpoint, охват, политика или версия правил
        могут сделать сравнение несопоставимым даже при HTTP 200.

        В `changes[].change` возможны следующие значения.

        - **new** — появилась находка.
        - **persisted** — проблема сохранилась.
        - **resolved** — устранение подтверждено свежими данными.
        - **unchanged** — результат без изменений.
        - **unverified** — недостаточно сопоставимых доказательств.

        Для подтверждённого анонимного чтения нужны новые отказы по тем же объектам.
        Повторное чтение одного отчёта исправление не подтверждает."""
        return asdict(history.compare(body.before_id, body.after_id))

    app.include_router(router)
    return app
