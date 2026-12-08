# КБЖУ Дневник (PWA)

Мобильное веб-приложение (PWA) для учета калорий, белков, жиров и углеводов по фото и текстовому описанию блюд на базе FastAPI, SQLite и Google Gemini.

## Возможности
- Анализ блюд по фото и/или тексту через `google-genai` (`gemini-3.5-flash-lite`).
- Клиентское сжатие фотографий перед отправкой.
- Предпросмотр расчета ИИ с пропорциональным пересчетом КБЖУ при изменении веса.
- Дневник питания с навигацией по датам, редактированием и удалением записей.
- Настройка суточных целей КБЖУ.
- Защита входа по логину и паролю с подписанной `HttpOnly` cookie (сессия 30 дней).
- Поддержка работы за reverse-proxy (Nginx / Cloudflare) с HTTPS и PWA (`manifest.json` + `sw.js`).

## Установка и запуск

1. Клонируйте репозиторий и перейдите в папку проекта:
   ```bash
   git clone https://github.com/ArtemSl1nko/kbzhu-tracker.git
   cd kbzhu-tracker
   ```

2. Установите зависимости:
   ```bash
   pip install -r requirements.txt
   ```

3. Создайте файл `.env` на основе `.env.example` и настройте параметры.
   Тимур / администратор сервера задает в `.env` логин и пароль (`AUTH_USERNAME` и `AUTH_PASSWORD`), ключ Gemini API и параметры домена:
   ```env
   GEMINI_API_KEY=ваш_ключ
   GEMINI_MODEL=gemini-3.5-flash-lite
   HOST=0.0.0.0
   PORT=8000

   # Авторизация
   AUTH_USERNAME=admin
   AUTH_PASSWORD=changeme
   SECRET_KEY=случайная_секретная_строка

   # Для продакшена за Nginx / Cloudflare с SSL:
   DOMAIN=food.zenisoft.net.ua
   HTTPS_ONLY=true
   ```
   > При локальной разработке оставьте `DOMAIN=` пустым и `HTTPS_ONLY=false`. Если `SECRET_KEY` не задан, при старте сервера будет сгенерирован случайный ключ в памяти.

4. Запустите сервер:
   ```bash
   uvicorn main:app --host 0.0.0.0 --port 8000 --reload
   ```

5. Откройте в браузере `http://localhost:8000` (или ваш домен на продакшене).

## Пример конфигурации Nginx (Reverse Proxy + HTTPS)

```nginx
server {
    listen 80;
    server_name food.zenisoft.net.ua;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name food.zenisoft.net.ua;

    # ssl_certificate /etc/letsencrypt/live/food.zenisoft.net.ua/fullchain.pem;
    # ssl_certificate_key /etc/letsencrypt/live/food.zenisoft.net.ua/privkey.pem;

    client_max_body_size 15M;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```
