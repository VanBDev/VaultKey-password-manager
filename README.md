# VaultKey

Менеджер паролей с шифрованием AES-256 и браузерным расширением.

## Запуск

```bash
pip install -r requirements.txt
python app.py
```

Приложение откроется автоматически на http://localhost:5000

## Расширение браузера

1. Откройте `chrome://extensions/`
2. Включите «Режим разработчика»
3. Нажмите «Загрузить распакованное расширение»
4. Выберите папку `extension/`

## Технологии

- Python, Flask, SQLAlchemy, SQLite
- AES-256, PBKDF2, JWT
- Chrome Extensions (Manifest V3)
