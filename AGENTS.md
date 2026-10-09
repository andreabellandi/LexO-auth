# LexO-auth

Implementare esclusivamente questo progetto Java 21. Non modificare LexO-server.
Riferimento: specifica tecnica LexO-auth v1.1, 9 ottobre 2026.
Nessun account o segreto predefinito. SQL parametrico; ruolo e grant sempre live.
Mantenere transazioni atomiche, logout immediato e lock globale ultimo admin.
Non dichiarare la release v1 completa senza tutte le verifiche richieste.
Aggiornare docs/TEST_REPORT.md e docs/IMPLEMENTATION_STATUS.md dopo ogni incremento.
Verifica: JAVA_HOME=/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home mvn clean verify.
