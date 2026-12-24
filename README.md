# Лабораторная работа № 7. Криптография Java

## Цель
Научиться выбирать и применять средства Java для защиты содержимого документа,
проверки целостности и подтверждения происхождения.

## Запуск
javac -encoding UTF-8 -d out src\ru\thendont\*.java src\ru\thendont\*\*.java
java -cp out ru.thendont.Main

## Что демонстрируется
- Список провайдеров JCA и провайдеры рабочих объектов
- SHA-256 (байты и файл блоками)
- AES-GCM: шифрование/расшифрование, формат document.enc = nonce(12) + ciphertext+tag(16)
- RSA-3072 SHA256withRSA: подпись и проверка
- HMAC-SHA256: тег и проверка через MessageDigest.isEqual
- Отказ при AEADBadTagException
- Опыты: изменение символа, повторное шифрование, повреждённый файл, чужая пара ключей
- Замеры времени для 1 Кб / 1 Мб / 10 Мб

## Файлы в work/
document.txt, document.sha256, document.enc, document.sig, document.mac, restored.txt
