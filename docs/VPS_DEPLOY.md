# Первый запуск Cloud Audit на VPS

Сценарий рассчитан на новую выделенную Ubuntu Server 24.04 LTS, обычного SSH-пользователя с sudo, SSH на TCP 22 и ноутбук с Bash (Linux, macOS или WSL). Панель и Swagger доступны через SSH. Caddy входит в образ панели. Домен и публичный веб-порт не требуются. Для установки через Git см. [обновление в README](../README.md#обновление-vps-через-ssh). Команды для ноутбука выполняйте в одном терминале из корня проекта. На VPS используйте отдельный терминал. Замените примеры адресов и имён своими.

## 1. Панель хостинга и ноутбук

1. Создайте VPS с публичным IP. Стартовая оценка для учебного стенда — 2 vCPU, 2 ГБ RAM и 20 ГБ диска. Сохраните доступ к консоли восстановления.
2. Если отдельного ключа ещё нет, выполните на ноутбуке команду ниже. Не перезаписывайте существующие ключи. Задайте парольную фразу. В панель хостинга загрузите только содержимое файла с расширением .pub.

```bash
ssh-keygen -t ed25519 -f ~/.ssh/cloud_audit_vps
cat ~/.ssh/cloud_audit_vps.pub
```

3. В firewall хостинга разрешите входящий TCP 22 только со своего внешнего IPv4 /32 и при необходимости IPv6 /128. Запретите прочие входящие подключения к службе, включая 80, 443, 8000 и 18000. Оставьте исходящий доступ для DNS, обновлений, Docker и S3. Если меняете правила действующего сервера, проверьте вторую SSH-сессию до удаления прежних разрешений. Подробности и UFW приведены в разделе «Сетевой экран» ниже.
4. На ноутбуке подставьте имя пользователя из панели (часто ubuntu) и IP VPS. Сверьте отпечаток ключа хоста с данными консоли провайдера при первом входе.

```bash
VPS=ubuntu@203.0.113.20
KEY="$HOME/.ssh/cloud_audit_vps"
ssh -i "$KEY" "$VPS"
```

Если хостинг дал только root, создайте обычного пользователя через консоль VPS командами `adduser auditor` и `usermod -aG sudo auditor`. Если загрузили ключ именно для root на чистой VM, установите его для нового пользователя через `install -d -m 700 -o auditor -g auditor /home/auditor/.ssh` и `install -m 600 -o auditor -g auditor /root/.ssh/authorized_keys /home/auditor/.ssh/authorized_keys`. Копируйте только если там исключительно ваши ключи. Во второй сессии войдите как auditor и проверьте `sudo -v`. В дальнейшем используйте VPS=auditor@адрес.

## 2. VPS — обновления и Docker

```bash
cat /etc/os-release
sudo apt update
sudo apt upgrade -y
sudo apt install -y ca-certificates curl openssl nano
```

Если появился /var/run/reboot-required, перезагрузите новую VM через sudo reboot и войдите повторно. При уже установленном Docker сначала проверьте версии и пропустите установку, если Compose поддерживает up --wait. Для чистой Ubuntu используйте [репозиторий Docker](https://docs.docker.com/engine/install/ubuntu/).

```bash
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null <<EOF_DOCKER
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $(. /etc/os-release && echo "$VERSION_CODENAME")
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF_DOCKER
sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker
sudo docker compose version
sudo docker run --rm hello-world
```

Ожидается сообщение Hello from Docker. Завершите SSH-сессию командой exit, чтобы вернуться на ноутбук.

## 3. Ноутбук — передача проекта

Убедитесь, что в HEAD есть нужный релиз. Проверьте наличие frontend/Dockerfile в коммите. При необходимости заново задайте VPS и KEY из первого шага. Команда берёт только отслеживаемые файлы выбранного релиза. Локальные ключи, история и виртуальное окружение остаются на ноутбуке. Доступ VPS к GitHub не требуется. При таком переносе на сервере нет каталога .git. Для обновления повторите шаги 3 и 5 в прежнем каталоге установки.

```bash
git log -1 --oneline
set -o pipefail
git archive HEAD Dockerfile .dockerignore compose.yaml Caddyfile api.env.example requirements.txt requirements-api.txt src/cloud_audit frontend | ssh -i "$KEY" "$VPS" 'mkdir -p ~/cloud-audit && tar -xf - -C ~/cloud-audit'
ssh -i "$KEY" "$VPS"
```

## 4. VPS — токен и хранилища

```bash
cd ~/cloud-audit
(umask 077; set -C; { printf 'CLOUD_AUDIT_API_KEY='; openssl rand -hex 32; tail -n +2 api.env.example; } > .env.api)
nano .env.api
```

Команда создаёт новый ключ службы один раз. Если файл уже есть, откройте его без повторной генерации. Сохраните ключ в менеджере паролей. Для VK замените учебные имена в CLOUD_AUDIT_ALLOWED_BUCKETS на свои через запятую. Для другого S3 оставьте эту переменную пустой и раскомментируйте CLOUD_AUDIT_S3_PROFILES, заменив endpoint, регион и бакеты. Нужен хотя бы один профиль. AUDIT_DOMAIN оставьте localhost. Ключи S3 сюда не помещайте. В nano сохраните Ctrl+O, Enter и выйдите Ctrl+X.

## 5. VPS — запуск и проверка

```bash
cd ~/cloud-audit
chmod 600 .env.api
sudo docker compose --env-file .env.api config --quiet
sudo docker compose --env-file .env.api up -d --build --wait
sudo docker compose --env-file .env.api ps
curl -fsS http://127.0.0.1:8000/health
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8000/providers
```

Ожидаются healthy, привязка 127.0.0.1:8000, status ok и код 401 без токена. Не публикуйте полный вывод config. Если контейнер не запускается, смотрите `sudo docker compose --env-file .env.api logs --tail 60 api web`. Проверьте конфигурацию и доступ к реестру. При сбое Docker Hub есть альтернативная сборка из раздела про HTTPS ниже.

## 6. Ноутбук — панель и Swagger

Выйдите с VPS через exit. В локальном терминале запустите [туннель SSH](https://man.openbsd.org/ssh).

```bash
ssh -i "$KEY" -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -L 127.0.0.1:18000:127.0.0.1:8000 "$VPS"
```

Терминал останется занят без приглашения. Откройте [панель](http://127.0.0.1:18000/) без ввода токена. Доступ к локальному порту даёт доступ к общей истории и запуску проверок. Для ручных запросов откройте [Swagger UI](http://127.0.0.1:18000/docs). Нажмите Authorize, выберите **только HTTPBearer**, вставьте ключ службы без слова Bearer. Проверьте GET /providers и GET /buckets с нужным provider. В POST /scans выберите Try it out, укажите свой профиль и бакет, нажмите Execute.

```json
{"provider":"vk_cloud","buckets":["my-training-bucket"],"external_only":true,"max_objects":1}
```

Проверьте incomplete, external_status, errors и limitations. HTTP 200 означает получение сводки. Для восьми внутренних проверок следуйте [инструкции полного аудита](API.md). Не показывайте на экране секреты из тела запроса и примера curl. Ctrl+C закрывает только туннель. Для следующего подключения достаточно заново задать VPS и KEY и повторить команду туннеля.

## 7. Обслуживание

На VPS работайте из ~/cloud-audit. После изменения .env.api выполните `sudo docker compose --env-file .env.api up -d --force-recreate --wait`. Служба запускается после перезагрузки через restart: unless-stopped. Для ручной остановки выполните `sudo docker compose --env-file .env.api stop`, для запуска — `sudo docker compose --env-file .env.api up -d --wait`.

Перед обновлением остановите API, сделайте защищённый снимок диска VPS с томом state и запустите службу. Не используйте down -v, если нужна история. При смене сети заранее добавьте в firewall новый внешний IP, проверьте доступ и уберите старое разрешение.

## Сетевой экран

| Входящий TCP на VPS | SSH-туннель | Прямой HTTPS |
|---|---|---|
| 22 или ваш порт SSH | Только адрес администратора | Только адрес администратора |
| 443 | Закрыт | Только адреса пользователей |
| 80 | Закрыт | Закрыт при DNS-01 или своём сертификате |
| 8000 | Закрыт | Закрыт |
| Остальные входящие на выделенной VM | Запрет по умолчанию | Запрет по умолчанию |

### Правила провайдера

1. Откройте веб-консоль восстановления VPS, сохраните текущую SSH-сессию и сделайте копию действующих правил. Проверьте фактический порт SSH.
2. Создайте группу безопасности для выделенной VM. Сначала добавьте разрешение SSH для своего IPv4, например `203.0.113.10/32`. Для IPv6 добавьте отдельное правило с `/128`. Если IPv6 не используется, оставьте входящий IPv6 закрытым.
3. Для прямого HTTPS добавьте TCP 443 отдельно для каждого разрешённого адреса, например `203.0.113.10/32` и `198.51.100.20/32`. Не разрешайте SSH каждому пользователю HTTPS.
4. Привяжите группу к сетевому интерфейсу VM. Проверьте подключение во второй SSH-сессии. Уберите широкие разрешения для этих портов из всех связанных групп, включая `0.0.0.0/0` и `::/0`. Убедитесь, что для остальных входящих действует запрет. Проверьте SSH ещё раз до закрытия первой сессии.
5. Сохраните исходящие подключения для DNS, синхронизации времени, установки пакетов, реестра образов и HTTPS к доверенным S3-сервисам. При смене IP добавляйте новое разрешение до удаления старого. При потере доступа восстановите правила через консоль провайдера.

**Docker и UFW.** Опубликованные Docker-порты могут обходить фильтрацию UFW. Для профиля https используйте внешний firewall провайдера. Если его нет, выбирайте SSH-туннель с портом API на loopback. Не отключайте управление сетевыми правилами Docker. См. [документацию Docker](https://docs.docker.com/engine/network/packet-filtering-firewalls/).

На новой выделенной Ubuntu VM можно дополнительно ограничить SSH через UFW. Сверьте существующие разрешения и порт, замените IP в примере. При нестандартном SSH-порте замените 22. Команды рассчитаны на вариант с туннелем.

```bash
sudo ufw status numbered
sudo ufw allow proto tcp from 203.0.113.10 to any port 22
sudo ufw default deny incoming
sudo ufw enable
sudo ufw status verbose
```

Старые разрешения продолжают действовать. Перед их удалением проверьте доступ из второй сессии. [Инструкция Ubuntu по UFW](https://ubuntu.com/server/docs/how-to/security/firewalls/).

## Прямой доступ по HTTPS

Встроенный профиль Caddy автоматически запрашивает публичный сертификат при обычном доступе из интернета. При ограничении портов 80 и 443 списком IP сервер удостоверяющего центра не сможет выполнить стандартные HTTP-01 и TLS-ALPN-01 проверки. Это касается и продления. См. [механизмы проверки Caddy](https://caddyserver.com/docs/automatic-https#types-of-challenges).

Для закрытого 443 подготовьте выпуск через DNS-01 с модулем вашего DNS-провайдера либо используйте готовый сертификат. Стандартный образ проекта не содержит настроенной интеграции с DNS. Для готового сертификата смонтируйте каталог с fullchain.pem и privkey.pem в caddy через дополнительный volume `/etc/cloud-audit/tls:/etc/cloud-audit/tls:ro`. Добавьте в блок домена Caddyfile строку `tls /etc/cloud-audit/tls/fullchain.pem /etc/cloud-audit/tls/privkey.pem`. Храните закрытый ключ вне проекта, ограничьте права, настройте продление и перезагрузку Caddy после замены. Используйте адрес https напрямую.

### Запуск с доменом

1. Установите Docker с Compose на VM. Перенесите проект без локальных секретов, виртуального окружения и состояния. Создайте новый `.env.api` уже на сервере.
2. Укажите в `AUDIT_DOMAIN` доменное имя без схемы и пути. Направьте DNS на VM. Для публичной проверки сертификата Caddy нужны доступные извне порты TCP 80 и 443. Для закрытого доступа используйте способ выше. Порт 8000 оставьте закрытым извне.
3. Выполните команды ниже. Убедитесь, что сертификат действителен, прежде чем передавать ключи.

```bash
docker compose --env-file .env.api --profile https up -d --build --wait
docker compose --env-file .env.api --profile https ps
```

Откройте `https://ВАШ-ДОМЕН/` или `https://ВАШ-ДОМЕН/docs`. После смены настроек повторите запуск. Для остановки используйте `docker compose --env-file .env.api --profile https down`. Сохраняйте тома `state` и `certificates`. При недоступности Docker Hub базовый образ можно заранее собрать командой `docker compose --env-file .env.api build --build-arg PYTHON_IMAGE=public.ecr.aws/docker/library/python:3.12-slim --build-arg NODE_IMAGE=public.ecr.aws/docker/library/node:22-alpine api web` и затем запустить без `--build`.

## Проверка сетевого доступа

- С разрешённого адреса проверьте /health (200), /providers без токена (401) и /providers с токеном (200).
- С другого внешнего адреса проверьте отсутствие соединения с закрытыми портами. Даже ответ 401 от службы с запрещённого адреса означает, что сетевое ограничение не сработало.
- Для туннеля внешний TCP 8000 и 443 должны быть закрыты с обоих адресов. Повторите проверки по IPv6, если он назначен.
- Не демонстрируйте токены и облачные ключи на экране. При утечке замените секрет, пересоздайте контейнеры api и web и проверьте отказ для старого токена.
