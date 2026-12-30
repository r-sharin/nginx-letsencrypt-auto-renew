# nginx-auto-ssl

Один контейнер с NGINX и менеджером сертификатов на TypeScript. NGINX обслуживает трафик. Менеджер читает конфигурацию, импортирует сертификаты, выпускает сертификаты через ACME HTTP-01 и DNS-01 (Beget) и обновляет рабочие файлы без редактирования оригиналов.

## Образ v0.4.1

После публикации в GitHub Container Registry образ для Linux AMD64 и ARM64 можно проверить без запуска сервера.

```sh
docker run --rm ghcr.io/r-sharin/nginx-auto-ssl:0.4.1 --version
```

Ожидаемый вывод — `nginx-auto-ssl 0.4.1`. Для запуска готового образа в [compose.yaml](compose.yaml) удалите строку `build: .`, укажите `image: ghcr.io/r-sharin/nginx-auto-ssl:0.4.1` и используйте `docker compose up -d`. [Что входит в выпуск](CHANGELOG.md#v041).

## Быстрый старт из исходников

Для локальной проверки нужны Docker Compose и свободные TCP-порты 80 и 443. В комплекте используется [пример с самоподписанным сертификатом](examples/minimal/conf.d/site.conf). Домен, открытый доступ из интернета и аккаунт ACME ему не нужны.

```sh
docker compose up -d --build
docker compose exec nginx nginx-auto-ssl status
curl -I --resolve example.test:80:127.0.0.1 http://example.test/
curl -k --resolve example.test:443:127.0.0.1 https://example.test/
docker compose down
```

Ожидаются 308 и ответ `nginx-auto-ssl is running`. В PowerShell используйте `curl.exe`. Ключ `-k` отключает проверку доверия и подходит только для демонстрации. Обычный клиент отклоняет самоподписанный сертификат.

## Подключить свой сайт

Скопируйте [.env.example](.env.example) в `.env`, укажите `CONFIG_DIR=./config` и создайте `config/conf.d/site.conf`. Замените домен и адрес backend. Имя backend должно разрешаться из контейнера.

```nginx
server {
    #@@ ssl auto
    #@@ http redirect
    #@@ https generate

    listen 80;
    server_name example.com;

    location / {
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_pass http://backend:8080;
    }
}
```

Убедитесь, что все публичные A и AAAA указывают на нужный сервер и снаружи доступен TCP 80. Для HTTPS откройте TCP 443. Проверьте [условия центра сертификации](https://letsencrypt.org/repository/). Для регистрации аккаунта установите `ACME_AGREE_TOS=true` только при согласии с условиями. `ACME_EMAIL` задаёт контакт.

Начните с `ACME_STAGING=true`. Примените изменения окружения командой `docker compose up -d --build`. Проверьте `docker compose logs -f nginx` и `docker compose exec nginx nginx-auto-ssl status --json`. Сертификаты staging не имеют публичного доверия. Для рабочего выпуска установите `ACME_STAGING=false` и пересоздайте контейнер через `docker compose up -d`. У каждого окружения свои аккаунт и хранилище. Отдельный параметр `ACME_DIRECTORY_URL` переключает на пользовательский HTTPS-каталог ACME и имеет приоритет над staging.

В [compose.yaml](compose.yaml) staging включён по умолчанию. При прямом запуске образа без Compose выберите окружение явно. Без `ACME_STAGING` образ использует production. Без согласия на регистрацию новый аккаунт не создаётся.

Для собственного УЦ задайте в `.env` значение вида `ACME_DIRECTORY_URL=https://ca.example.org/directory`. Пустое значение сохраняет выбор по `ACME_STAGING`. При обновлении с 0.3.2 проверьте `.env` перед пересозданием контейнера. Теперь Compose передаёт эту переменную менеджеру, поэтому непустой URL переключит окружение. Запросы ACME и ARI, включая переходы по перенаправлениям, требуют HTTPS.

## Wildcard и DNS-01 через Beget

Для сертификата на `example.com` и `*.example.com` используйте [инструкцию по Beget](docs/beget.md) и [пример с файлом секрета](examples/beget/nginx-auto-ssl.yaml). Для группы укажите `challenge: dns-01` и `dns_provider: beget`. Входящий порт 80 для этой проверки не требуется. По умолчанию менеджер ждёт появления TXT до двух часов в фоне. Обычные группы продолжают использовать HTTP-01.

В 0.4.1 менеджер создаёт отсутствующий поддомен `_acme-challenge` в Beget при первой публикации и сохраняет его для продлений. После проверки он удаляет только свои значения TXT. Для диагностики без записи используйте [`nginx-auto-ssl check-beget example.com`](docs/beget.md#как-проверить-доступ-без-изменения-dns).

## Что подключать

| Путь в контейнере | Содержимое |
|---|---|
| `/config:ro` | `nginx-auto-ssl.yaml`, `conf.d/*.conf`, `stream.d/*.conf`, `modules.d/`, необязательный `nginx.conf` |
| `/certificates:ro` | Внешние сертификаты по имени группы |
| `/var/lib/nginx-auto-ssl` | Один постоянный Volume для ключей, аккаунтов, заказов и рабочих версий |

Для запуска с обычными путями NGINX можно подключить `/etc/nginx/conf.d` и `/etc/nginx/nginx.conf`. Не монтируйте одновременно две разные конфигурации одного сайта. Приоритет имеет `/config/nginx.conf`. Для своего главного файла явно укажите `include conf.d/*.conf;` в `http` и при необходимости `include stream.d/*.conf;` в `stream`. Базовый шаблон находится в [docker/nginx.conf](docker/nginx.conf).

## Примеры

- [Обратный прокси с настройками в конфиге NGINX](examples/reverse-proxy/conf.d/app.conf)
- [Группы и индивидуальные настройки](examples/multiple-domains/nginx-auto-ssl.yaml)
- [Внешние сертификаты](examples/external-certificates/nginx-auto-ssl.yaml)
- [WebSocket](examples/websocket/conf.d/site.conf) — при HTTPS клиент должен сразу использовать `wss://`
- [TCP и UDP](examples/stream/stream.d/services.conf) — опубликуйте дополнительные порты и настройте адреса upstream
- [Установка GeoIP](examples/custom-modules/modules.d/packages.yaml)

## Эксплуатация

- [Настройки, группы и правила преобразования](docs/configuration.md)
- [Сертификаты, Volume, резервное копирование](docs/storage.md)
- [Управление через CLI, лимиты и диагностика](docs/operations.md)
- [Дополнительные модули](docs/modules.md)

## Разработка

Нужны Node.js 24+ и npm. Контейнер использует Node.js 26 и NGINX Stable Alpine Slim. Для полного теста нужен Docker с Linux-контейнерами. Команды для POSIX-оболочки:

```sh
npm ci --ignore-scripts
npm test
docker build -t nginx-auto-ssl:dev .
docker run --rm -i --network none --entrypoint sh nginx-auto-ssl:dev < tests/smoke.sh
docker run --rm -i --network none --entrypoint sh nginx-auto-ssl:dev < tests/reload.sh
docker run --rm -i --network none --entrypoint sh nginx-auto-ssl:dev < tests/http.sh
node tests/pebble.mjs
node tests/pebble.mjs --dns
docker build -f tests/upgrade.Dockerfile -t nginx-auto-ssl:upgrade .
node tests/pebble.mjs --upgrade
```

В PowerShell передавайте скрипты в контейнер без преобразования переводов строк.

```powershell
cmd.exe /d /c "docker run --rm -i --network none --entrypoint sh nginx-auto-ssl:dev < tests\smoke.sh"
cmd.exe /d /c "docker run --rm -i --network none --entrypoint sh nginx-auto-ssl:dev < tests\reload.sh"
cmd.exe /d /c "docker run --rm -i --network none --entrypoint sh nginx-auto-ssl:dev < tests\http.sh"
```

`tests/reload.sh` проверяет обновление цепочки, ротацию ручных PEM, восстановление после отклонённого изменения SAN и ошибку reload при занятом порте. Тест ACME загружает официальный Pebble для Linux AMD64, проверяет SHA-256, запускает его и NGINX в одном контейнере без внешней сети. Он проверяет SAN, ARI, повторное применение выданного сертификата после сбоя, ручное и плановое продление. В режиме `--dns` локальный DNS-сервер и имитация Beget позволяют проверить одновременный HTTP-01, перезапуск, выпуск и продление wildcard, редиректы и очистку TXT. Публичный УЦ и настоящий аккаунт Beget не используются.

`tests/http.sh` проверяет IPv6, защиту сайта, автоматические редиректы и таймаут CLI. В режиме `--upgrade` тест Pebble сначала запускает менеджер из образа 0.4.0, затем текущую версию с тем же анонимным томом. Проверяются серийный номер, файлы аккаунта и продление. Рабочие тома не используются.

## Публикация в GHCR

После `npm test` выполните `npm run check:release -- v0.4.1`. Проверка сверяет тег с версией приложения, lock-файлом, собранной CLI и заголовком в [истории выпусков](CHANGELOG.md).

[GitHub Actions](.github/workflows/ci.yml) публикует образ только при отправке тега `v0.4.1` для этой версии. Обе архитектуры должны пройти тесты, включая проверку версии внутри контейнера. На AMD64 дополнительно запускается Pebble. Обычный push ветки и ручной запуск workflow выполняют только проверки.

Для публикации используется `GITHUB_TOKEN` с правом `packages: write`. Образ получает теги `0.4.1`, `v0.4.1` и `latest`. После первой публикации проверьте видимость пакета в GitHub Packages и состав образа командой `docker buildx imagetools inspect ghcr.io/r-sharin/nginx-auto-ssl:0.4.1`.
