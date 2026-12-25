"""Документация HTTP-контракта. Схемы ответов используются только для OpenAPI."""
from dataclasses import dataclass, field
from typing import Annotated, Literal

from fastapi import Body, Path, Query
from pydantic import BaseModel, Field

from cloud_audit.models.history import HistoryPage, ReportComparison
from cloud_audit.models.scanning import BucketScanResult, ScanRun
from cloud_audit.models.security import Finding, SecurityReport
from cloud_audit.rules.registry import default_rules
from cloud_audit import __version__

INTRO = """
Проверка доступа к S3-бакетам и сравнение результатов до и после исправлений.

### Первый запуск

1. Нажмите **Authorize** и выберите **один** способ входа. Для HTTPBearer вставьте токен службы без слова Bearer.
   Для APIKeyHeader используйте тот же токен. Два заголовка одновременно дадут 401.
2. Найдите профиль в **GET /providers** и передайте его имя в **GET /buckets**.
3. Откройте **POST /scans**, выберите пример, нажмите **Try it out**, замените учебные значения и выполните **Execute**.
4. Сохраните **id** всей проверки для повторного чтения сводки. Для отчёта, Markdown и сравнения
   используйте **buckets[].internal_report_id** соответствующего бакета.

**Конфиденциальность.** Используйте SSH-туннель или доверенный HTTPS. Ключи S3 нужны только в теле полного
аудита. Swagger может показать их в редакторе и команде curl. Для демонстрации откройте готовый отчёт по ID.
Оператор имеет доступ ко всей истории этой установки.

**Как читать результат.** HTTP 200 означает, что запрос обработан. Проверяйте `incomplete`,
`errors`, `limitations` и статусы этапов. Нулевое число подтверждённых нарушений при неполном охвате
не гарантирует безопасность. Служба не изменяет настройки бакета и не выполняет запись или удаление через API.

Примеры ответов ниже сокращены до одного объекта и правила. Во вкладке **Schema** приведены полные схемы.
"""

TAGS = [
    dict(name='Состояние', description='Доступность HTTP-службы. Авторизация не нужна.'),
    dict(name='Подготовка', description='Выбор подключения и разрешённых ресурсов перед проверкой.'),
    dict(name='Сканирование', description='Запуск аудита и чтение сводки по одному или нескольким бакетам.'),
    dict(name='Отчёты', description='Результаты внутренней проверки отдельного бакета в JSON и Markdown.'),
    dict(name='История и сравнение', description='Поиск внутренних отчётов и подтверждение исправлений.'),
]

SCAN_ID = '0123456789abcdef0123456789abcdef'
BEFORE = '11111111111111111111111111111111'
AFTER = '22222222222222222222222222222222'
ID_FORMAT = '32 символа из 0–9 и a–f в нижнем регистре. Введите свой идентификатор.'
ScanId = Annotated[str, Path(description='Идентификатор сводки, полученный после запуска аудита. ' + ID_FORMAT,
                             json_schema_extra={'example': SCAN_ID})]
ReportId = Annotated[str, Path(description='Идентификатор внутреннего отчёта из сводки или истории. ' + ID_FORMAT,
                               json_schema_extra={'example': BEFORE})]
ProviderName = Annotated[str, Query(description='Значение provider из GET /providers. Укажите явно, если vk_cloud не настроен.',
                                    json_schema_extra={'example': 'vk_cloud'})]
PageSize = Annotated[int, Query(ge=1, le=500, description='Максимальное число записей на странице.',
                                json_schema_extra={'example': 20})]
PageOffset = Annotated[int, Query(ge=0, le=1000000, description='Число записей, которые нужно пропустить. Первая страница начинается с 0.',
                                  json_schema_extra={'example': 0})]

SCAN_BODY = Body(description='Выберите режим. Имена в примерах условные. Используйте только разрешённые бакеты.',
                 openapi_examples={
    'external': dict(summary='Внешняя проверка без ключей S3', value={
        'provider': 'vk_cloud', 'buckets': ['coursework-private'], 'external_only': True, 'max_objects': 5}),
    'full': dict(summary='Полный аудит с ключами S3', description='Замените оба учебных значения перед отправкой.', value={
        'provider': 'vk_cloud', 'region': 'us-east-1', 'buckets': ['coursework-private'],
        'credentials': {'access_key_id': 'EXAMPLE_ACCESS_ID', 'secret_access_key': 'EXAMPLE_SECRET'},
        'external_only': False, 'max_objects': 5}),
    'multiple': dict(summary='Два бакета одного профиля', value={
        'provider': 'lab_s3', 'buckets': ['training-one', 'training-two'], 'max_objects': 10}),
})
COMPARE_BODY = Body(description='Используйте идентификаторы внутренних отчётов одного бакета в порядке сбора.',
                    openapi_examples={'pair': dict(summary='До и после исправления',
                                                    value={'before_id': BEFORE, 'after_id': AFTER})})


class ApiError(BaseModel):
    """Безопасное сообщение об ошибке без входного тела или ответа SDK."""
    detail: str = Field(description='Причина отказа. Чувствительные параметры скрыты.')


class Health(BaseModel):
    """Состояние процесса API."""
    status: Literal['ok'] = Field(description='HTTP-служба готова отвечать.')
    version: str = Field(description='Версия установленного приложения.')


class Provider(BaseModel):
    """Профиль из серверной конфигурации без ключей и списка бакетов."""
    provider: str = Field(description='Имя для GET /buckets и POST /scans.')
    endpoint: str = Field(description='Доверенный HTTPS-адрес S3.')
    region: str = Field(description='Регион подписи запросов.')
    addressing_style: Literal['path', 'virtual'] = Field(description='Имя бакета в пути или в поддомене.')


class Advice(BaseModel):
    """Локальная подсказка по найденной проблеме."""
    problem: str = Field(description='Что обнаружено и насколько это подтверждено.')
    fix: str = Field(description='Предлагаемые действия администратора.')
    verify: str = Field(description='Как проверить результат после ручного исправления.')


class BucketAdvice(Advice):
    """Одно правило на бакет. Подтверждённое нарушение имеет приоритет над риском."""
    rule_id: str = Field(description='Идентификатор из GET /rules.')
    status: Literal['confirmed_violation', 'potential_risk'] = Field(description='Степень подтверждения проблемы.')
    objects: list[str] | None = Field(None, description='Только при подтверждённом чтении. Ключи объектов с успешной анонимной пробой.')


class ScanSummary(BaseModel):
    """Сводные счётчики, включая бакеты с неполным охватом."""
    buckets_checked: int = Field(description='Число бакетов в сводке.')
    violations: int = Field(description='Число уникальных пар бакет/правило со статусом confirmed_violation на любом этапе.')


@dataclass(frozen=True, kw_only=True)
class BucketResponse(BucketScanResult):
    """Внешние пробы, статус внутреннего аудита и подсказки для одного бакета."""
    internal_report_id: Annotated[str | None, Field(description='ID для /reports. null, если отчёт не создан.')]
    external_status: Literal['complete', 'incomplete', 'failed']
    internal_status: Literal['complete', 'incomplete', 'failed', 'skipped']
    advice: list[BucketAdvice]


@dataclass(frozen=True, kw_only=True)
class ScanResponse(ScanRun):
    """Сохранённые данные запуска с вычисляемой сводкой и признаком неполного охвата."""
    id: Annotated[str, Field(description='ID сводки для GET /scans/{scan_id}.', examples=[SCAN_ID])]
    authenticated: Annotated[bool, Field(description='Запрошен подписанный этап. Успех проверяйте по internal_status.')]
    buckets: tuple[BucketResponse, ...]
    incomplete: Annotated[bool, Field(description='Есть неполный этап, ошибка выбора или ограничение охвата.')] = field()
    summary: ScanSummary


class EvidenceText(BaseModel):
    """Источник данных и наблюдаемый результат для панели."""
    source: str
    result: str


@dataclass(frozen=True, kw_only=True)
class ReportFinding(Finding):
    """Вывод правила с доказательствами, риском и необязательной русской подсказкой."""
    status: Literal['passed', 'confirmed_violation', 'potential_risk', 'insufficient_data', 'not_applicable']
    advice: Advice | None = None
    explanation_ru: str | None = None
    evidence_ru: list[EvidenceText] | None = None


@dataclass(frozen=True, kw_only=True)
class ReportResponse(SecurityReport):
    """Внутренний отчёт одного бакета. Для идентификации S3 учитывайте resource_namespace."""
    id: Annotated[str, Field(description='ID отчёта для чтения и сравнения.', examples=[BEFORE])]
    results: tuple[ReportFinding, ...]
    limitations_ru: list[str] | None = None


_ERRORS = {
    401: ('Нужен один действительный токен службы. Проверьте ключ доступа.', 'Invalid API key'),
    403: ('Профиль или хотя бы один бакет вне списка разрешений.', 'Bucket outside allowed scope'),
    404: ('Сохранённые данные недоступны. Проверьте тип ID, его формат и установку службы.', 'Report unavailable'),
    422: ('Проверьте параметры, типы полей и согласованность режима. Регион должен совпадать с профилем.',
          'Invalid parameters or credentials mode'),
    429: ('Уже выполняется сканирование. Дождитесь его завершения и повторите запрос.', 'Scan already running'),
    500: ('Не удалось сформировать сводку. Проверьте доступность хранилища состояния на сервере.', 'Scan failed'),
}


def operation(tag, summary, model, success, *errors, example=None):
    """Описывает ответы без повторной сериализации сохранённых объектов при выдаче."""
    ok = {'description': success}
    if model is not None:
        ok['model'] = model
    if example is not None:
        media = 'text/plain' if model is None else 'application/json'
        ok['content'] = {media: {'example': example}}
    responses = {200: ok}
    for status in errors:
        description, detail = _ERRORS[status]
        if status == 403 and model == list[str]:
            description, detail = 'Профиль отсутствует в конфигурации.', 'Provider outside allowed scope'
        if status == 422 and model != ScanResponse:
            description = 'Неверный формат или значение параметра. Проверьте ограничения в схеме.'
        error = {'example': {'detail': detail}}
        responses[status] = {'description': description, 'content': {'application/json': error}}
        if model is None:
            # PlainTextResponse иначе привяжет схему ошибки к text/plain вместо JSON.
            error['schema'] = {'$ref': '#/components/schemas/ApiError'}
        else:
            responses[status]['model'] = ApiError
    return dict(tags=[tag], summary=summary, responses=responses)


# Связанные учебные примеры. Для краткости оставлено по одному объекту и правилу.
_BUCKET = 'coursework-private'
_ENDPOINT = 'https://hb.ru-msk.vkcloud-storage.ru'
_RESOURCE = dict(id=_BUCKET, name=_BUCKET)
_T1 = '2026-01-15T10:00:00+00:00'
_T2 = '2026-01-15T11:00:00+00:00'
_OBJECT = 'example.txt'
_RULE = 'anonymous-read'
_POLICY = dict(data_sensitivity='unknown', required_controls=['versioning'], allowed_external_accounts=[],
               required_permissions=[], exceptions=[], trusted_project_ids=[])
_PROBE = dict(operation='read', target=_OBJECT, outcome='allowed', http_status=206, checked_at=_T1,
              preparation='none', cleanup='not_needed')
_FINDING = dict(rule_id=_RULE, status='confirmed_violation', explanation='Unsigned read succeeded.',
                evidence=[dict(field='read', source='unsigned_request', observation_status='allowed', value='206')],
                risk=dict(level='high', score=6, likelihood=3, impact=2, rationale='Public read confirmed.',
                          affected_operations=['read'], model_version=1),
                recommendation='Review public read permissions.', verification='Repeat the unsigned read.',
                limitations=['only_tested_requests'])
_ADVICE = dict(problem='Без авторизации удалось прочитать данные объекта.',
               fix='Проверьте публичные разрешения в политике бакета и ACL объекта.',
               verify='Повторите аудит того же объекта после исправления.')
_DISCOVERY = dict(keys=[_OBJECT], status='complete', limit=5)
_SCAN_EXAMPLE = dict(
    id=SCAN_ID, schema_version=1, namespace=_ENDPOINT, started_at=_T1, completed_at='2026-01-15T10:00:02+00:00',
    selection_source='explicit', selection_status='complete', max_objects=5, authenticated=True,
    buckets=[dict(bucket=_BUCKET, external_status='complete',
                  external=dict(probes=[_PROBE], discovery=dict(_DISCOVERY, source='anonymous')),
                  external_findings=[_FINDING], internal_status='complete', internal_report_id=BEFORE,
                  internal_discovery=dict(_DISCOVERY, source='authenticated'), errors=[], limitations=[],
                  target=dict(name=_BUCKET, object_keys=[], allow_mutations=False, allow_residue=False, policy=_POLICY),
                  advice=[dict(_ADVICE, rule_id=_RULE, status='confirmed_violation', objects=[_OBJECT])])],
    errors=[], incomplete=False, summary=dict(buckets_checked=1, violations=1))
_CONTEXT = dict(snapshot_id='3'*32, resource_namespace=_ENDPOINT, ruleset_version='1', scope='bucket_and_selected_objects',
                object_keys=[_OBJECT], policy=_POLICY, collection_status='complete_for_scope', evaluation_status='complete')
_REPORT_EXAMPLE = dict(_CONTEXT, id=BEFORE, schema_version=3, mode='vk', resource=_RESOURCE,
                       snapshot_collected_at=_T1, evaluated_at='2026-01-15T10:00:01+00:00', limitations=[],
                       limitations_ru=[], results=[dict(_FINDING, advice=_ADVICE, explanation_ru=_ADVICE['problem'],
                              evidence_ru=[dict(source='Запрос без подписи', result='Доступ разрешён')])])
_COMPARE_EXAMPLE = dict(
    before_id=BEFORE, after_id=AFTER, before_resource=_RESOURCE, after_resource=_RESOURCE,
    before_observed_at=_T1, after_observed_at=_T2, comparable=True, reasons=[],
    before_context=_CONTEXT, after_context=dict(_CONTEXT, snapshot_id='4'*32),
    changes=[dict(rule_id=_RULE, change='resolved', reason='Fresh comparable evidence no longer reports the finding',
                  before=_FINDING, after=dict(_FINDING, status='passed', explanation='Unsigned read denied.',
                  evidence=[dict(field='read', source='unsigned_request', observation_status='denied', value='403')],
                  risk=dict(level='none', score=0, likelihood=0, impact=0, rationale='No finding for this rule',
                            affected_operations=['read'], model_version=1)))])
_HISTORY_EXAMPLE = dict(total=1, limit=20, offset=0, entries=[
    dict(id=BEFORE, mode='vk', resource=_RESOURCE, observed_at=_T1, recorded_at='2026-01-15T10:00:02+00:00',
         run_status='complete', selected_rules=[_RULE], status_counts={'confirmed_violation': 1},
         resource_namespace=_ENDPOINT)])

HEALTH = operation('Состояние', 'Проверить доступность службы', Health, 'Процесс отвечает.',
                   example={'status': 'ok', 'version': __version__})
PROVIDERS = operation('Подготовка', 'Получить профили S3', list[Provider], 'Разрешённые подключения.', 401,
                      example=[dict(provider='vk_cloud', endpoint='https://hb.ru-msk.vkcloud-storage.ru',
                                    region='us-east-1', addressing_style='path')])
BUCKETS = operation('Подготовка', 'Узнать разрешённые бакеты профиля', list[str], 'Имена бакетов.', 401, 403, 422,
                    example=['coursework-private', 'coursework-public'])
RULES = operation('Подготовка', 'Получить идентификаторы правил', list[str], 'Правила внутреннего аудита.', 401,
                  example=[rule.id for rule in default_rules()])
SCAN = operation('Сканирование', 'Запустить аудит бакетов', ScanResponse, 'Сводка завершённого запуска, возможно неполная.',
                 401, 403, 422, 429, 500, example=_SCAN_EXAMPLE)
SAVED = operation('Сканирование', 'Открыть сохранённую сводку', ScanResponse, 'Сводка с рекомендациями.', 401, 404, 422,
                  example=_SCAN_EXAMPLE)
REPORT = operation('Отчёты', 'Прочитать внутренний отчёт', ReportResponse, 'Результаты правил и доказательства.', 401, 404, 422,
                   example=_REPORT_EXAMPLE)
MARKDOWN = operation('Отчёты', 'Получить отчёт в Markdown', None, 'Текст Markdown в UTF-8.', 401, 404, 422,
                     example='# Отчёт об аудите\n\n## Чтение объектов без подписи\n\n**Как исправить**\n\nПроверьте ACL объекта.')
HISTORY = operation('История и сравнение', 'Найти внутренние отчёты', HistoryPage, 'Страница истории и общее число записей.',
                    401, 422, example=_HISTORY_EXAMPLE)
COMPARE = operation('История и сравнение', 'Сравнить два аудита', ReportComparison, 'Сопоставимость и изменения по правилам.',
                    401, 404, 422, example=_COMPARE_EXAMPLE)
