package ru.thendont.experiments;

import ru.thendont.encryption.EncryptedDocument;
import ru.thendont.encryption.EncryptionService;
import ru.thendont.hash.HashService;
import ru.thendont.mac.MacService;
import ru.thendont.signature.SignatureService;

import javax.crypto.SecretKey;
import java.security.KeyPair;
import java.util.Arrays;

public class PerformanceExperiment {

    @FunctionalInterface
    interface Operation {
        Object run() throws Exception;
    }

    private static volatile Object sink;

    static double measure(Operation op) throws Exception {
        for (int i = 0; i < 5; i++)
            sink = op.run();
        long start = System.nanoTime();
        for (int i = 0; i < 20; i++)
            sink = op.run();
        return (System.nanoTime() - start) / 20.0 / 1_000_000;
    }

    static double medianOfThree(Operation op) throws Exception {
        double[] v = {measure(op), measure(op), measure(op)};
        Arrays.sort(v);
        return v[1];
    }

    public static void run(HashService hash, EncryptionService enc,
                           SignatureService sig, MacService mac,
                           SecretKey aesKey, SecretKey macKey, KeyPair pair) throws Exception {
        int[] sizes = {1024, 1_048_576, 10_485_760};

        System.out.println("\n=== Производительность (медиана трёх средних, мс) ===");
        System.out.printf("%-22s %12s %12s %12s%n", "Операция", "1 Кб", "1 Мб", "10 Мб");

        for (int size : sizes) {
            byte[] data = new byte[size];
            for (int j = 0; j < data.length; j++)
                data[j] = (byte) (j * 31 + 7);

            EncryptedDocument pre = enc.encrypt(data, aesKey);
            byte[] signature = sig.sign(data, pair.getPrivate());
            double h = medianOfThree(() -> hash.hash(data));
            double e = medianOfThree(() -> enc.encrypt(data, aesKey));
            double d = medianOfThree(() -> enc.decrypt(pre, aesKey));
            double m = medianOfThree(() -> mac.compute(data, macKey));
            double s = medianOfThree(() -> sig.sign(data, pair.getPrivate()));
            double v = medianOfThree(() -> sig.verify(data, signature, pair.getPublic()));

            System.out.printf("%-22s %12.4f %12.4f %12.4f%n", "SHA-256", h, h, h);
            System.out.printf("%-22s %12.4f %12.4f %12.4f%n", "AES-GCM encrypt", e, e, e);
            System.out.printf("%-22s %12.4f %12.4f %12.4f%n", "AES-GCM decrypt", d, d, d);
            System.out.printf("%-22s %12.4f %12.4f %12.4f%n", "HMAC-SHA256", m, m, m);
            System.out.printf("%-22s %12.4f %12.4f %12.4f%n", "RSA sign", s, s, s);
            System.out.printf("%-22s %12.4f %12.4f %12.4f%n", "RSA verify", v, v, v);
            System.out.println();
        }
    }
}