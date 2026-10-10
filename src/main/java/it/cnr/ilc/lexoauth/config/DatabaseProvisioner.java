package it.cnr.ilc.lexoauth.config;

import java.net.URI;
import java.nio.file.Files;
import java.sql.*;
import java.util.Properties;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;

/** Runs before pool/Flyway. PostgreSQL itself and login roles must already exist. */
public final class DatabaseProvisioner {
    private DatabaseProvisioner() {}
    public record Target(String database,String maintenanceUrl) {}
    public static Target target(String url,DatabaseProvisioningProperties settings) {
        try {
            if(!url.startsWith("jdbc:postgresql://")) throw new IllegalArgumentException();
            URI uri=URI.create(url.substring(5));String host=uri.getHost();
            if(host!=null && host.startsWith("[") && host.endsWith("]")) host=host.substring(1,host.length()-1);
            String name=uri.getPath()==null?"":uri.getPath().substring(1);
            if(host==null || !settings.allowedHosts().contains(host) || uri.getUserInfo()!=null || uri.getFragment()!=null
                    || !name.matches("[A-Za-z_][A-Za-z0-9_]{0,62}")) throw new IllegalArgumentException();
            if(uri.getRawQuery()!=null) for(String parameter:uri.getRawQuery().split("&")) {
                String key=java.net.URLDecoder.decode(parameter.split("=",2)[0],java.nio.charset.StandardCharsets.UTF_8);
                if(java.util.Set.of("user","password","pghost","pgport","pgdbname","host","port","dbname","service","servicefile").contains(key.toLowerCase(java.util.Locale.ROOT))) throw new IllegalArgumentException();
            }
            return new Target(name,"jdbc:postgresql://"+uri.getRawAuthority()+"/"+settings.maintenanceDatabase()
                    +(uri.getRawQuery()==null?"":"?"+uri.getRawQuery()));
        } catch(RuntimeException ex) { throw new IllegalStateException("Automatic database creation requires an allowed local host and a simple database name"); }
    }
    public static void provision(Environment environment,DatabaseProperties timeouts,DatabaseProvisioningProperties settings) {
        if(!settings.enabled()) return;
        var binder=Binder.get(environment);
        String url=binder.bind("spring.datasource.hikari.jdbc-url",String.class).orElse(environment.getProperty("spring.datasource.url",""));
        if(url.isBlank()) return; // Normal required-property validation reports an absent datasource.
        Target target=target(url,settings);
        String user=binder.bind("spring.datasource.hikari.username",String.class).orElse(environment.getProperty("spring.datasource.username",""));
        String password=binder.bind("spring.datasource.hikari.password",String.class).orElse(environment.getProperty("spring.datasource.password",""));
        Properties application=connectionProperties(user,password,timeouts);
        try(var ignored=DriverManager.getConnection(url,application)) { return; }
        catch(SQLException ex) {
            if(!"3D000".equals(ex.getSQLState())) throw failure("Cannot connect to the configured PostgreSQL database",ex);
        }
        String administrativePassword=settings.password()==null?environment.getProperty("DB_CREATION_PASSWORD",password):settings.password();
        var credentialFile=settings.passwordFile();
        String configuredFile=environment.getProperty("DB_CREATION_PASSWORD_FILE","");
        if(credentialFile==null && !configuredFile.isBlank()) credentialFile=java.nio.file.Path.of(configuredFile);
        try {
            if(credentialFile!=null) {
                administrativePassword=Files.readString(credentialFile);
                if(administrativePassword.endsWith("\n")) administrativePassword=administrativePassword.substring(0,administrativePassword.length()-1);
                if(administrativePassword.endsWith("\r")) administrativePassword=administrativePassword.substring(0,administrativePassword.length()-1);
            }
        } catch(java.io.IOException ex) { throw new IllegalStateException("Cannot read the configured database creation credential file"); }
        var provisioning=connectionProperties(settings.username()==null || settings.username().isBlank()?user:settings.username(),administrativePassword,timeouts);
        try(var connection=DriverManager.getConnection(target.maintenanceUrl(),provisioning)) {
            // Session advisory lock: CREATE DATABASE is forbidden inside a transaction.
            try(var lock=connection.prepareStatement("SELECT pg_advisory_lock(hashtextextended(?,730001))")) {
                lock.setQueryTimeout(timeouts.queryTimeoutSeconds());lock.setString(1,target.database());lock.execute();
            }
            try(var exists=connection.prepareStatement("SELECT 1 FROM pg_database WHERE datname=?")) {
                exists.setQueryTimeout(timeouts.queryTimeoutSeconds());exists.setString(1,target.database());
                try(var rows=exists.executeQuery()) {
                    if(!rows.next()) {
                        // Identifiers cannot be JDBC parameters. PostgreSQL quotes both using %I;
                        // all input data enters format() as bound parameters, never concatenated SQL.
                        String command;
                        try(var format=connection.prepareStatement("SELECT format('CREATE DATABASE %I OWNER %I',?::text,?::text)")) {
                            format.setQueryTimeout(timeouts.queryTimeoutSeconds());
                            format.setString(1,target.database());format.setString(2,user);
                            try(var result=format.executeQuery()) { result.next();command=result.getString(1); }
                        }
                        try(var statement=connection.createStatement()) { statement.setQueryTimeout(timeouts.queryTimeoutSeconds());statement.execute(command); }
                    }
                }
            }
        } catch(SQLException ex) { throw failure("Cannot create the configured database; check CREATEDB and owner permissions",ex); }
        try(var ignored=DriverManager.getConnection(url,application)) { /* Verify runtime credentials before Flyway. */ }
        catch(SQLException ex) { throw failure("Created database cannot be accessed with the runtime credentials",ex); }
    }
    private static Properties connectionProperties(String username,String password,DatabaseProperties timeouts) {
        var values=new Properties();values.setProperty("user",username);values.setProperty("password",password);
        values.setProperty("connectTimeout",Integer.toString(timeouts.connectTimeoutSeconds()));
        values.setProperty("socketTimeout",Integer.toString(timeouts.socketTimeoutSeconds()));return values;
    }
    private static IllegalStateException failure(String message,SQLException exception) {
        // Do not attach driver messages/SQL/credentials to startup logs.
        return new IllegalStateException(message+" (SQLSTATE "+exception.getSQLState()+")");
    }
}
