"""Русское представление HTTP-отчёта. Исходные поля остаются доступны клиентам API."""
import json

from cloud_audit.reports.formatting import safe, code

RULES = {
    'bucket-versioning-enabled': 'Сохранение версий объектов',
    'anonymous-read': 'Чтение объектов без подписи',
    'anonymous-list': 'Получение списка без подписи',
    'anonymous-write': 'Разрешения на анонимную запись',
    'anonymous-delete': 'Разрешения на анонимное удаление',
    'unapproved-external-access': 'Явный доступ несогласованных внешних получателей',
    'excess-explicit-permissions': 'Явные права сверх необходимых',
    'bucket-acl-disabled': 'Отключены ли списки доступа ACL',
}

LIMITS = {
    'only_selected_objects_collected': 'Собраны сведения только о выбранных объектах.',
    'object_acl_not_collected': 'Списки доступа объектов не получены.',
    'object_contents_not_stored': 'Содержимое объектов не сохранялось.',
    'object_contents_not_collected': 'Содержимое объектов не собиралось.',
    'account_controls_not_collected': 'Настройки защиты на уровне аккаунта не проверялись.',
    'sequential_requests_not_atomic': 'Запросы выполнялись по очереди. Между ними настройки могли измениться.',
    'only_selected_rules_evaluated': 'Проверены только выбранные правила.',
    'only_selected_targets_and_supported_policy_subset': 'Проверены выбранные ресурсы и поддерживаемая часть политики.',
    'policy_data_or_conditions_not_resolved': 'Не удалось полностью оценить политику доступа или её условия.',
    'anonymous_requests_not_performed': 'Для этой операции анонимные запросы не выполнялись.',
    'mutation_probes_use_generated_objects_only': 'Для проб записи и удаления используются только временные объекты.',
    'only_explicit_grants_in_selected_scope': 'Учтены только явно выданные права в пределах проверки.',
    'implicit_internal_permissions_not_evaluated': 'Неявные внутренние права не оценивались.',
    'conditions_and_unmapped_actions_not_evaluated': 'Условия и нераспознанные действия политики не оценивались.',
    'grants_are_not_runtime_access_confirmation': 'Наличие разрешения не подтверждает фактический доступ.',
    'trusted_project_context_missing': 'Не указан список доверенных проектов.',
    'required_permissions_baseline_missing': 'Не заданы необходимые для работы права.',
    'configured_subject_not_observed': 'Указанный получатель не найден среди проверенных разрешений.',
    'public_policies_remain_possible': 'Политика бакета может разрешать публичный доступ даже при отключённых ACL.',
    'application_acl_compatibility_not_tested': 'Совместимость приложений с отключением ACL не проверялась.',
    'acl_applicability_unknown': 'Не удалось установить, действуют ли списки доступа.',
    'acl_data_unavailable': 'Часть списков доступа недоступна.',
    'object_targets_not_selected': 'Объекты для проверки не выбраны.',
    'invalid_acl_data': 'Не удалось разобрать список доступа.',
    'policy_data_unavailable': 'Политика бакета недоступна.',
    'unsupported_principal_form': 'Не удалось распознать формат получателя прав.',
    'policy_conditions_or_not_elements_unresolved': 'Не все условия и исключения политики удалось оценить.',
    'unmapped_actions_or_wildcards': 'Не все действия и шаблоны прав распознаны.',
    'object_policy_targets_not_selected': 'Не выбраны объекты для проверки политики.',
    'invalid_policy_data': 'Не удалось разобрать политику бакета.',
    'probe_cleanup_failed': 'Не удалось подтвердить очистку временных объектов.',
    'only_tested_requests': 'Вывод относится только к выполненным запросам.',
}

PASSED = {
    'bucket-versioning-enabled': 'Версионирование включено. Возможность восстановления данных отдельно не проверялась.',
    'bucket-acl-disabled': 'Списки доступа отключены. Политика бакета проверяется отдельно.',
    'unapproved-external-access': 'В проверенной области не обнаружены несогласованные получатели прав.',
    'excess-explicit-permissions': 'Явные права проверенных получателей не превышают заданный перечень.',
}

LABELS = {
    'complete': 'Завершено', 'incomplete': 'Неполный результат', 'partial': 'Частично',
    'insufficient_data': 'Недостаточно данных', 'not_applicable': 'Неприменимо',
    'confirmed_violation': 'Нарушение', 'potential_risk': 'Возможный риск', 'passed': 'Пройдено',
    'none': 'Нет', 'unknown': 'Не определён', 'low': 'Низкий', 'medium': 'Средний',
    'high': 'Высокий', 'critical': 'Критический',
    'available': 'Получены данные', 'absent': 'Настройка отсутствует', 'access_denied': 'В доступе отказано',
    'unsupported': 'Не поддерживается', 'error': 'Ошибка запроса', 'missing': 'Нет данных',
    'not_tested': 'Не проверялось', 'unverified': 'Не подтверждено',
    'not_found': 'Не найдено', 'allowed': 'Доступ разрешён', 'denied': 'Доступ запрещён',
    'bucket_configuration_only': 'Настройки бакета', 'bucket_and_selected_objects': 'Бакет и выбранные объекты',
}

SOURCES = {
    'get_bucket_versioning': 'Версионирование', 'get_bucket_policy': 'Политика бакета',
    'get_bucket_acl': 'Список доступа бакета', 'get_object_acl': 'Список доступа объекта',
    'get_bucket_ownership_controls': 'Управление владением объектами',
    'get_public_access_block': 'Блокировка публичного доступа',
    'anonymous_list_objects_v2': 'Анонимный запрос списка', 'anonymous_get_object': 'Анонимное чтение',
    'anonymous_put_object': 'Анонимная запись', 'anonymous_delete_object': 'Анонимное удаление',
    'scope': 'Область проверки', 'not_collected': 'Источник не опрошен', 'unsigned_request': 'Запрос без подписи',
}


def explain(row):
    """Формулирует вывод по правилу без повторной оценки риска."""
    if row.get('advice'):
        return row['advice']['problem']
    if row['status'] == 'passed':
        return PASSED.get(row['rule_id'], 'В проверенной части конфигурации анонимное разрешение не обнаружено.')
    if row['status'] == 'not_applicable':
        return 'Правило неприменимо к выбранной области проверки.'
    return 'Собранных данных недостаточно для вывода. Проверьте доступность источников и ограничения аудита.'


def observation_result(item):
    """Отличает результат анонимного запроса от успешного сбора сведений о нём."""
    status = LABELS.get(item['observation_status'], 'Нет данных')
    if not item['source'].startswith('anonymous_') or item['observation_status'] != 'available':
        return status
    try:
        details = json.loads(item['value'])
    except (TypeError, ValueError):
        return status
    if not isinstance(details, dict):
        return status
    outcome = LABELS.get(details.get('outcome'), status)
    http = details.get('http_status')
    return f'{outcome} · HTTP {http}' if isinstance(http, int) else outcome


def describe_report(data):
    """Добавляет русские пояснения к копии отчёта, включая сохранённые ранее результаты."""
    data['limitations_ru'] = [LIMITS.get(item, 'Дополнительное ограничение приведено в исходных данных.')
                              for item in data['limitations']]
    for row in data['results']:
        row['explanation_ru'] = explain(row)
        row['evidence_ru'] = []
        for item in row['evidence']:
            source = SOURCES.get(item['source'], 'Данные проверки')
            if item['field'].startswith(('object_acl:', 'anonymous_read:')):
                source += ' · ' + item['field'].split(':', 1)[1]
            pair = {'source': source, 'result': observation_result(item)}
            if pair not in row['evidence_ru']:
                row['evidence_ru'].append(pair)
    return data


def report_markdown(data):
    """Готовит русскую выгрузку с отдельным приложением исходных доказательств."""
    lines = ['# Отчёт об аудите', '', 'Бакет — ' + safe(data['resource']['id']),
             '', 'Идентификатор отчёта — ' + safe(data['id']), '', 'Адрес хранилища — ' + safe(data['resource_namespace']),
             '', 'Версия правил — ' + safe(data['ruleset_version']), '', 'Режим — ' + safe(data['mode']),
             '', 'Время сбора — ' + safe(data['snapshot_collected_at']), '', 'Время оценки — ' + safe(data['evaluated_at']),
             '', 'Область проверки — ' + LABELS.get(data['scope'], 'Не указана'),
             '', 'Сбор данных — ' + LABELS.get(data['collection_status'], 'Нет данных'),
             '', 'Оценка — ' + LABELS.get(data['evaluation_status'], 'Нет данных'),
             '', '| Правило | Результат | Риск | Балл | Принятое исключение |', '|---|---|---|---|---|']
    for row in data['results']:
        risk = row['risk']
        cells = (RULES.get(row['rule_id'], row['rule_id']), LABELS[row['status']],
                 LABELS.get(risk['level'], 'Не определён'), risk['score'], row.get('exception_reason'))
        lines.append('| ' + ' | '.join(map(safe, cells)) + ' |')
    for row in data['results']:
        lines += ['', '## ' + safe(RULES.get(row['rule_id'], row['rule_id'])), '', safe(row['explanation_ru'])]
        if advice := row.get('advice'):
            lines += ['', '**Как исправить**', '', safe(advice['fix']), '', '**Как проверить**', '', safe(advice['verify'])]
        lines += ['', '**Источники данных**', '']
        lines.extend('- ' + safe(item['source']) + ' — ' + safe(item['result']) for item in row['evidence_ru'])
    lines += ['', '## Ограничения проверки', '']
    lines.extend('- ' + safe(message) for message in data['limitations_ru'])
    lines += ['', '## Исходные доказательства и политика аудита', '',
              code({'policy': data['policy'], 'results': [{'rule_id': r['rule_id'], 'evidence': r['evidence']}
                                                          for r in data['results']]})]
    return '\n'.join(lines) + '\n'
