package ru.thendont;

import java.security.Provider;
import java.security.Security;

public class ProviderInfoService {

    public static void printProviders() {
        System.out.println("=== Провайдеры в порядке приоритета ===");
        for (Provider p : Security.getProviders()) {
            System.out.printf("%s %s: %s (%d сервисов)%n", p.getName(), p.getVersionStr(), p.getInfo(), p.getServices().size());
            p.getServices().stream()
                    .map(s -> s.getType() + " / " + s.getAlgorithm())
                    .sorted()
                    .forEach(s -> System.out.println("  " + s));
        }
    }

    public static void printProvider(String label, Provider provider) {
        System.out.printf("%-28s -> %s %s%n", label, provider.getName(), provider.getVersionStr());
    }
}