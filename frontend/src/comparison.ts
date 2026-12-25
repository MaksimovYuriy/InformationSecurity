const reasons: Record<string, string> = {
  resource_identity_changed: 'Выбраны разные бакеты.',
  resource_namespace_unknown_or_changed:
    'Адрес хранилища изменился или неизвестен.',
  coverage_changed: 'Изменилась область проверки.',
  audit_policy_changed: 'Изменилась политика аудита.',
  ruleset_version_unknown_or_changed:
    'Версия правил изменилась или неизвестна.',
  observation_time_reversed: 'Отчёты выбраны в обратном порядке.',
  probe_cleanup_failed: 'Очистка временных объектов не подтверждена.',
  rule_not_executed_in_both_runs:
    'В одном из отчётов нет результата этого правила.',
  new_observation_required:
    'Для подтверждения изменений нужен новый сбор данных.',
  matching_new_unsigned_denial_required:
    'Нужно подтвердить отказ в анонимном доступе к тем же ресурсам.',
  insufficient_or_inapplicable_result:
    'Недостаточно данных или правило неприменимо.',
  'Finding remains, including accepted exceptions':
    'Проблема сохраняется, в том числе при наличии согласованного исключения.',
  'Previously checked rule now reports a finding':
    'Повторная проверка выявила новую проблему.',
  'New unsigned requests deny the previously accessible targets':
    'Повторные запросы без подписи получили отказ для ранее доступных ресурсов.',
  'Fresh comparable evidence no longer reports the finding':
    'Повторная проверка подтвердила устранение проблемы.',
  'Result unchanged; not a remediation event':
    'Результат не изменился. Устранение проблемы не подтверждено.',
}
export function reasonText(reason: string) {
  return (
    reasons[reason] ??
    reason
      .split(', ')
      .map((key) => reasons[key] ?? 'Подробности доступны в исходных данных.')
      .join(' ')
  )
}
