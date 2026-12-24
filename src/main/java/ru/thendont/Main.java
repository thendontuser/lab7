package ru.thendont;

import ru.thendont.encryption.EncryptedDocument;
import ru.thendont.encryption.EncryptionService;
import ru.thendont.encryption.EncryptionServiceImpl;
import ru.thendont.experiments.PerformanceExperiment;
import ru.thendont.experiments.Experiments;
import ru.thendont.hash.HashService;
import ru.thendont.hash.HashServiceImpl;
import ru.thendont.mac.MacService;
import ru.thendont.mac.MacServiceImpl;
import ru.thendont.signature.SignatureService;
import ru.thendont.signature.SignatureServiceImpl;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.HexFormat;

public class Main {

    public static void main(String[] args) throws Exception {
        Path dir = Path.of("work");
        Files.createDirectories(dir);
        Path source = dir.resolve("document.txt");
        if (!Files.exists(source))
            Files.writeString(source, "Тестовый документ для лабораторной работы №7.\n");

        byte[] data = Files.readAllBytes(source);

        ProviderInfoService.printProviders();

        HashService hash = new HashServiceImpl();
        EncryptionService encryption = new EncryptionServiceImpl();
        SignatureService signature = new SignatureServiceImpl();
        MacService mac = new MacServiceImpl();

        KeyGenerator aesGen = KeyGenerator.getInstance("AES");
        aesGen.init(256);
        SecretKey aesKey = aesGen.generateKey();

        KeyGenerator hmacGen = KeyGenerator.getInstance("HmacSHA256");
        hmacGen.init(256);
        SecretKey macKey = hmacGen.generateKey();

        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(3072);
        KeyPair pair = rsa.generateKeyPair();

        byte[] digest = hash.hash(data);
        Files.writeString(dir.resolve("document.sha256"), HexFormat.of().formatHex(digest));

        byte[] sig = signature.sign(data, pair.getPrivate());
        Files.write(dir.resolve("document.sig"), sig);

        byte[] tag = mac.compute(data, macKey);
        Files.write(dir.resolve("document.mac"), tag);

        EncryptedDocument enc = encryption.encrypt(data, aesKey);
        Files.write(dir.resolve("document.enc"), EncryptionServiceImpl.toFileBytes(enc));

        System.out.println("\n=== Провайдеры рабочих объектов ===");
        ProviderInfoService.printProvider("MessageDigest SHA-256", ((HashServiceImpl) hash).lastProvider());
        ProviderInfoService.printProvider("Cipher AES/GCM/NoPadding", ((EncryptionServiceImpl) encryption).lastProvider());
        ProviderInfoService.printProvider("Signature SHA256withRSA", ((SignatureServiceImpl) signature).lastProvider());
        ProviderInfoService.printProvider("Mac HmacSHA256", ((MacServiceImpl) mac).lastProvider());

        System.out.println("\n=== Проверка на стороне получателя ===");
        byte[] raw = Files.readAllBytes(dir.resolve("document.enc"));
        EncryptedDocument readDoc = EncryptionServiceImpl.fromFileBytes(raw);
        byte[] restored = encryption.decrypt(readDoc, aesKey);

        byte[] expectedHash = HexFormat.of().parseHex(Files.readString(dir.resolve("document.sha256")));
        byte[] actualHash = hash.hash(restored);
        boolean hashOk = java.security.MessageDigest.isEqual(expectedHash, actualHash);
        System.out.println("SHA-256 совпадает: " + hashOk);

        byte[] readSig = Files.readAllBytes(dir.resolve("document.sig"));
        boolean sigOk = signature.verify(restored, readSig, pair.getPublic());
        System.out.println("Подпись RSA верна: " + sigOk);

        byte[] readTag = Files.readAllBytes(dir.resolve("document.mac"));
        boolean macOk = mac.verify(restored, readTag, macKey);
        System.out.println("HMAC верен: " + macOk);

        if (hashOk && sigOk && macOk) {
            Path restoredPath = dir.resolve("restored.txt");
            Files.write(restoredPath, restored);
            long mismatch = Files.mismatch(source, restoredPath);
            System.out.println("Files.mismatch(source, restored) = " + mismatch + (mismatch == -1 ? " (совпадает)" : " (различается)"));
        } else
            System.out.println("Документ отклонён: проверки не пройдены");


        Experiments.run(dir, source, data, hash, encryption, signature, mac, aesKey, macKey, pair);

        PerformanceExperiment.run(hash, encryption, signature, mac, aesKey, macKey, pair);
    }
}