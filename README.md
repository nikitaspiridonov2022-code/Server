# Cryptogram Android

Исправленная Android-обёртка Cryptogram с локальным WebView-интерфейсом, камерой/микрофоном и TON-иконкой.

## Сборка

Откройте папку `Cryptogram_Android` в Android Studio и дождитесь Gradle Sync.
Для GitHub Actions workflow не требует `gradlew`: используется Gradle 8.7.

## API-сервер

`server.js` слушает порт 8080. Для Android Emulator адрес `http://10.0.2.2:8080` уже настроен в `MainActivity.kt`.
Для физического телефона замените `apiBaseUrl` на HTTPS-адрес вашего сервера (предпочтительно) либо LAN-IP компьютера при локальном тесте.

`server.js` также исправлен: корневой `/` теперь отдаёт существующий `app/src/main/assets/index.html`, а не отсутствующий `Cryptogram_ACCOUNT_SYSTEM.html`.

## Медиа

Камера и микрофон запрашивают Android-разрешения. WebView разрешает audio/video capture после выдачи системного разрешения.

## Важно

Это не делает Node.js сервер частью APK. Сервер должен быть запущен отдельно и доступен устройству.

## Security fixes
- User actions now require a server-issued Bearer session token.
- Existing IDs cannot be overwritten by `/api/auth/register`.
- Telegram Mini App `initData` authentication is supported via `POST /api/auth/telegram` when `TELEGRAM_BOT_TOKEN` is configured.
- NFT transfers use the authenticated session's user ID, not a trusted `from_user_id` from the client.
- Room creation/message sending and message reads require authentication and membership.
- JSON writes are serialized through an async write queue and atomic temp-file rename.
- Request bodies are limited to 2 MiB before buffers are appended.
- Web client is served from the independent `public/index.html` directory.

### Environment
For production set `TELEGRAM_BOT_TOKEN`, `ADMIN_SALT`, and `ADMIN_HASH` as environment variables. Do not commit secrets to Git.
