package ru.thendont.experiments;

import ru.thendont.encryption.EncryptedDocument;
import ru.thendont.encryption.EncryptionService;
import ru.thendont.encryption.EncryptionServiceImpl;
import ru.thendont.hash.HashService;
import ru.thendont.mac.MacService;
import ru.thendont.signature.SignatureService;

import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.HexFormat;

public class Experiments {

    public static void run(Path dir, Path source, byte[] data,
                           HashService hash, EncryptionService encryption,
                           SignatureService signature, MacService mac,
                           SecretKey aesKey, SecretKey macKey, KeyPair pair) throws Exception {

        System.out.println("\n=== Опыт 1: изменение одного символа ===");
        String text = Files.readString(source);
        String changed = text.replaceFirst("документ", "докумен");
        Path changedFile = dir.resolve("changed.txt");
        Files.writeString(changedFile, changed);
        byte[] changedBytes = Files.readAllBytes(changedFile);

        System.out.printf("Исходный:  %s%n", HexFormat.of().formatHex(hash.hash(data)).substring(0, 12));
        System.out.printf("Изменённый: %s%n", HexFormat.of().formatHex(hash.hash(changedBytes)).substring(0, 12));
        System.out.println("Длина хеша, байт: " + hash.hash(changedBytes).length);
        byte[] tag = mac.compute(data, macKey);
        System.out.println("HMAC для изменённого с исходным тегом: " + mac.verify(changedBytes, tag, macKey));

        System.out.println("\n=== Опыт 2: повторное шифрование ===");
        EncryptedDocument e1 = encryption.encrypt(data, aesKey);
        EncryptedDocument e2 = encryption.encrypt(data, aesKey);
        System.out.println("Nonce совпали: " + Arrays.equals(e1.nonce(), e2.nonce()));
        System.out.println("Шифротексты совпали: " + Arrays.equals(e1.ciphertext(), e2.ciphertext()));
        byte[] d1 = encryption.decrypt(e1, aesKey);
        byte[] d2 = encryption.decrypt(e2, aesKey);
        System.out.println("Восстановленные совпали с исходным: " + (Arrays.equals(d1, data) && Arrays.equals(d2, data)));

        System.out.println("\n=== Опыт 3: повреждённый файл ===");
        byte[] raw = Files.readAllBytes(dir.resolve("document.enc"));
        byte[] copy = raw.clone();
        copy[12] ^= 1;
        Path damaged = dir.resolve("damaged.enc");
        Files.write(damaged, copy);
        try {
            EncryptedDocument bad = EncryptionServiceImpl.fromFileBytes(copy);
            encryption.decrypt(bad, aesKey);
            System.out.println("ОШИБКА: повреждённый файл принят");
        } catch (AEADBadTagException e) {
            System.out.println("Отказ: AEADBadTagException — " + e.getMessage());
        }
        System.out.println("Выходной файл для повреждённого: отсутствует");

        System.out.println("\n=== Опыт 4: проверка подписи ===");
        byte[] sig = signature.sign(data, pair.getPrivate());
        System.out.println("Исходный / первая пара:      " + signature.verify(data, sig, pair.getPublic()));
        System.out.println("Изменённый / первая пара:    " + signature.verify(changedBytes, sig, pair.getPublic()));

        KeyPairGenerator rsa2 = KeyPairGenerator.getInstance("RSA");
        rsa2.initialize(3072);
        KeyPair other = rsa2.generateKeyPair();
        System.out.println("Исходный / вторая пара:      " + signature.verify(data, sig, other.getPublic()));
    }
}