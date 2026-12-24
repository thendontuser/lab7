package ru.thendont.hash;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Provider;

public class HashServiceImpl implements HashService {

    private volatile Provider lastProvider;

    @Override
    public byte[] hash(byte[] data) throws GeneralSecurityException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        lastProvider = md.getProvider();
        return md.digest(data);
    }

    @Override
    public byte[] hash(Path file) throws IOException, GeneralSecurityException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        lastProvider = md.getProvider();
        try (InputStream in = Files.newInputStream(file)) {
            byte[] buffer = new byte[8192];
            int count;
            while ((count = in.read(buffer)) != -1)
                md.update(buffer, 0, count);
        }
        return md.digest();
    }

    public Provider lastProvider() {
        return lastProvider;
    }
}