# Дополнительные модули

Пример доступен в [examples/custom-modules](../examples/custom-modules). Для динамической установки создайте `/config/modules.d/packages.yaml`.

```yaml
packages: [geoip, image-filter]
```

Поддерживаются `geoip`, `image-filter`, `xslt` и `njs`. Менеджер при запуске проверяет пакеты и устанавливает отсутствующие через apk из официального репозитория NGINX. Установка требует root, доступной для записи файловой системы контейнера и сети. После изменения манифеста перезапустите контейнер. Для автономной работы положите пакеты в собственный производный образ при сборке.

В `/config/modules.d/geoip.conf` укажите загрузку нужных библиотек:

```nginx
load_module modules/ngx_http_geoip_module.so;
load_module modules/ngx_stream_geoip_module.so;
```

В [официальной сборке Alpine](https://github.com/nginx/docker-nginx/blob/master/stable/alpine/Dockerfile) используются версии, привязанные к релизу NGINX. Воспроизводимый вариант установки GeoIP при сборке:

```dockerfile
FROM nginx-auto-ssl:local
RUN apk add --no-cache -X "https://nginx.org/packages/alpine/v$(cut -d. -f1,2 /etc/alpine-release)/main" \
    "nginx-module-geoip=${NGINX_VERSION}-r${DYNPKG_RELEASE}"
```

База геолокации в образ не включена. У NGINX 1.30.9 штатный модуль использует Legacy DAT. Для MMDB нужна другая сборка. См. [документацию GeoIP](https://nginx.org/en/docs/http/ngx_http_geoip_module.html).

Разрешайте редактировать конфигурацию и добавлять `.so` только доверенным администраторам. Загруженный модуль выполняется внутри процесса NGINX.
