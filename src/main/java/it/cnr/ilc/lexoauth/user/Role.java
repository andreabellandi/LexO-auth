package it.cnr.ilc.lexoauth.user;

public enum Role {
    ADMINISTRATOR, REVIEWER, EDITOR, VIEWER;
    public boolean allows(String operation) {
        return switch(operation) {
            case "READ" -> true;
            case "WRITE" -> this != VIEWER;
            case "LOCK" -> this == ADMINISTRATOR || this == REVIEWER;
            case "ROOT_MANAGE", "ADMIN_ONLY" -> this == ADMINISTRATOR;
            default -> false;
        };
    }
}
