package ru.thendont.signature;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Signature;

public class SignatureServiceImpl implements SignatureService {

    private volatile Provider lastProvider;

    @Override
    public byte[] sign(byte[] data, PrivateKey key) throws GeneralSecurityException {
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(key);
        signer.update(data);
        lastProvider = signer.getProvider();
        return signer.sign();
    }

    @Override
    public boolean verify(byte[] data, byte[] signature, PublicKey key) throws GeneralSecurityException {
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(key);
        verifier.update(data);
        lastProvider = verifier.getProvider();
        return verifier.verify(signature);
    }

    public Provider lastProvider() {
        return lastProvider;
    }
}