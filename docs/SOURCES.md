# Источники для пояснительной записки

Дата проверки доступности перечисленных страниц: **22.11.2026**. Это первичные технические источники, а не готовый список литературы по шаблону кафедры. Автор записки должен оформить записи и дату собственного обращения по требованиям кафедры.

Документация Amazon S3 описывает исходный API и не доказывает полную совместимость VK Cloud. Особенности VK проверяются по документации провайдера и нашим реальным испытаниям. Документы latest могут описывать более новую версию SDK, чем закреплённая в проекте boto3 1.35.99.

| ID | Источник | Для какого утверждения использовать |
|---|---|---|
| S1 | VK Cloud. [Управление доступом (ACL)](https://github.com/vk-cs/docs-public/blob/master/docs/ru/storage/s3/concepts/access/s3-acl/s3-acl.md) | У бакета и объекта отдельные ACL; закрытый список не гарантирует закрытие конкретного файла |
| S2 | VK Cloud. [Разрешения ACL бакета и объекта](https://github.com/vk-cs/docs-public/blob/master/docs/ru/storage/s3/_includes/_s3_api_acl_permissions.md) | Различие READ/WRITE/FULL_CONTROL в контексте бакета и объекта |
| S3 | VK Cloud. [Политики доступа и Ownership Controls](https://github.com/vk-cs/docs-public/blob/master/docs/ru/storage/s3/concepts/access/bucket-policy/bucket-policy.md) | Модель политики, совместное действие с ACL и отключение ACL |
| S4 | VK Cloud. [Версионирование объектов](https://github.com/vk-cs/docs-public/blob/master/docs/ru/storage/s3/concepts/versioning/versioning.md) | Сохранение версий, null-версия и маркеры удаления |
| S5 | Amazon Web Services. [ListObjectsV2](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html) | Ограниченное перечисление и страницы объектов; не список всех бакетов |
| S6 | Amazon Web Services. [GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html) | Запрос объекта, различие доступа к текущей/конкретной версии, чтение диапазона |
| S7 | Amazon Web Services. [PutObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html) | Загрузка объекта и условный запрос If-None-Match |
| S8 | Amazon Web Services. [DeleteObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObject.html) | Разный смысл удаления без версионирования и с маркером удаления |
| S9 | Amazon Web Services. [Обзор ACL](https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html) | ACL, владение объектами и политика управления доступом; настройки AWS по умолчанию не переносить автоматически на VK |
| S10 | Python Software Foundation. [sqlite3 — Python 3.12](https://docs.python.org/3.12/library/sqlite3.html) | Встроенный интерфейс локальной БД без отдельного сервера |
| S11 | Amazon Web Services. [Boto3 documentation](https://docs.aws.amazon.com/boto3/latest/) | Официальный Python SDK; версию реализации брать из requirements.txt, не из заголовка latest |

## Как ссылаться на собственную реализацию

Не заменяй результат испытания ссылкой на документацию провайдера. Для фразы «на учебном стенде подтверждено анонимное удаление» нужны наш протокол/вывод, а не описание DeleteObject.

| Утверждение | Собственное основание |
|---|---|
| Реализовано восемь правил | `src/cloud_audit/rules/registry.py`, карточки правил и приёмочная матрица |
| Принята порядковая модель риска | `src/cloud_audit/rules/risk.py`; это проектное решение, не нормативный показатель |
| Используются конкретные версии зависимостей | `requirements.txt`, `pyproject.toml` |
| Выполнен конкретный прогон | Соответствующий протокол итерации с числом методов и датой |
| Подтверждены List/Get/Write/Delete | Протокол итерации 11 и исходные отдельные запуски |
| Обнаружение публичного чтения и его закрытие | Протоколы итераций 6/8/9/10 с разными свежими снимками и unsigned-пробами |
| Сработала ручная проверка пользователя | Сохранённый ScanRun и отдельный внутренний отчёт, если они доступны владельцу |

## Чего не следует добавлять без основания

Не выдумывать ISBN, номера ГОСТ, утверждённые нормы вероятности инцидента, проценты полноты/точности, платёжные условия провайдера или дату публикации динамической страницы. Предоставленное пользователем исходное задание — основание требований проекта, но его официальный титул/реквизиты нужно взять из материалов кафедры.
