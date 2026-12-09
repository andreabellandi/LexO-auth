package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.config.*;
import java.sql.*;
import java.util.*;
import java.util.concurrent.*;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.*;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.mock.env.MockEnvironment;
import org.testcontainers.postgresql.PostgreSQLContainer;
import static org.assertj.core.api.Assertions.*;

class DatabaseProvisioningIT {
    static final PostgreSQLContainer POSTGRES=new PostgreSQLContainer("postgres:18");
    @BeforeAll static void start() { POSTGRES.start(); }
    @AfterAll static void stop() { POSTGRES.stop(); }
    private String name() {return "lexo_"+UUID.randomUUID().toString().replace("-","");}
    private String url(String database) {return "jdbc:postgresql://"+POSTGRES.getHost()+":"+POSTGRES.getMappedPort(5432)+"/"+database;}
    private MockEnvironment environment(String database,String user,String password) {
        return new MockEnvironment().withProperty("spring.datasource.url",url(database))
                .withProperty("spring.datasource.username",user).withProperty("spring.datasource.password",password)
                .withProperty("lexo.database.provisioning.allowed-hosts",POSTGRES.getHost());
    }
    private void provision(MockEnvironment env) {
        var binder=Binder.get(env);DatabaseProvisioner.provision(env,binder.bindOrCreate("lexo.database",DatabaseProperties.class),
                binder.bindOrCreate("lexo.database.provisioning",DatabaseProvisioningProperties.class));
    }
    private void role(String user,String password,boolean createdb) throws Exception {
        try(var connection=DriverManager.getConnection(POSTGRES.getJdbcUrl(),POSTGRES.getUsername(),POSTGRES.getPassword());
            var format=connection.prepareStatement("SELECT format('CREATE ROLE %I LOGIN PASSWORD %L "+(createdb?"CREATEDB":"NOCREATEDB")+"',?::text,?::text)")) {
            format.setString(1,user);format.setString(2,password);
            try(var result=format.executeQuery()) {result.next();try(var statement=connection.createStatement()) {statement.execute(result.getString(1));}}
        }
    }
    @Test void preflightCreatesMissingDatabaseBeforeBeansAndFlywayRunsOnce() {
        String database=name();
        var properties=new String[]{"spring.datasource.url="+url(database),"spring.datasource.username="+POSTGRES.getUsername(),
                "spring.datasource.password="+POSTGRES.getPassword(),"lexo.database.provisioning.allowed-hosts="+POSTGRES.getHost()};
        var runner=new ApplicationContextRunner().withUserConfiguration(DatabaseStartupValidation.class)
                .withPropertyValues(properties).withBean("migrations",Flyway.class,()->{
                    var flyway=Flyway.configure().dataSource(url(database),POSTGRES.getUsername(),POSTGRES.getPassword()).load();flyway.migrate();return flyway;
                });
        runner.run(context->{assertThat(context).hasNotFailed();assertThat(context.getBean(Flyway.class).info().current().getVersion().toString()).isEqualTo("7");});
        runner.run(context->{assertThat(context).hasNotFailed();assertThat(context.getBean(Flyway.class).migrate().migrationsExecuted).isZero();});
    }
    @Test void leastPrivilegeCreatedbRoleCreatesOwnedDatabaseThenNeedsNoCreatedb() throws Exception {
        String user=name(),database=name(),password=UUID.randomUUID().toString();role(user,password,true);
        var env=environment(database,user,password);provision(env);
        try(var conn=DriverManager.getConnection(POSTGRES.getJdbcUrl(),POSTGRES.getUsername(),POSTGRES.getPassword());
            var stmt=conn.prepareStatement("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname=?")) {
            stmt.setString(1,database);try(var rs=stmt.executeQuery()){rs.next();assertThat(rs.getString(1)).isEqualTo(user);}
            try(var sql=conn.createStatement()){sql.execute("ALTER ROLE "+user+" NOCREATEDB");}
        }
        provision(env);
        assertThat(Flyway.configure().dataSource(url(database),user,password).load().migrate().migrationsExecuted).isEqualTo(7);
    }
    @Test void missingDatabaseWithoutCreatedbFailsWithSanitizedError() throws Exception {
        String user=name(),database=name(),password=UUID.randomUUID().toString();role(user,password,false);
        assertThatThrownBy(()->provision(environment(database,user,password))).hasMessageContaining("SQLSTATE 42501").hasNoCause();
        try(var conn=DriverManager.getConnection(POSTGRES.getJdbcUrl(),POSTGRES.getUsername(),POSTGRES.getPassword());
            var stmt=conn.prepareStatement("SELECT count(*) FROM pg_database WHERE datname=?")) {
            stmt.setString(1,database);try(var rs=stmt.executeQuery()){rs.next();assertThat(rs.getInt(1)).isZero();}
        }
    }
    @Test void separateProvisioningCredentialFromFileCreatesRuntimeOwnedDatabase() throws Exception {
        String user=name(),database=name(),password=UUID.randomUUID().toString();role(user,password,false);
        var file=java.nio.file.Files.createTempFile("lexo-db-provision-",".secret");
        try {
            java.nio.file.Files.writeString(file,POSTGRES.getPassword()+"\n");
            var env=environment(database,user,password).withProperty("lexo.database.provisioning.username",POSTGRES.getUsername())
                    .withProperty("DB_CREATION_PASSWORD_FILE",file.toString());
            provision(env);assertThat(Flyway.configure().dataSource(url(database),user,password).load().migrate().migrationsExecuted).isEqualTo(7);
        } finally {java.nio.file.Files.deleteIfExists(file);}
    }
    @Test void wrongRuntimePasswordDoesNotCreateDatabaseEvenWithValidBootstrapCredential() throws Exception {
        String user=name(),database=name(),password=UUID.randomUUID().toString();role(user,password,false);
        var env=environment(database,user,"incorrect").withProperty("lexo.database.provisioning.username",POSTGRES.getUsername())
                .withProperty("lexo.database.provisioning.password",POSTGRES.getPassword());
        assertThatThrownBy(()->provision(env)).hasMessageContaining("SQLSTATE 28P01").hasNoCause();
    }
    @Test void concurrentStartupCreatesDatabaseOnce() throws Exception {
        String database=name();var env=environment(database,POSTGRES.getUsername(),POSTGRES.getPassword());
        try(var executor=Executors.newFixedThreadPool(2)) {
            var barrier=new CyclicBarrier(2);
            Callable<Boolean> start=()->{barrier.await();provision(env);return true;};
            var first=executor.submit(start);var second=executor.submit(start);
            assertThat(first.get(20,TimeUnit.SECONDS)).isTrue();assertThat(second.get(20,TimeUnit.SECONDS)).isTrue();
        }
        assertThat(Flyway.configure().dataSource(url(database),POSTGRES.getUsername(),POSTGRES.getPassword()).load().migrate().migrationsExecuted).isEqualTo(7);
    }
    @Test void hikariJdbcUrlOverrideDefinesActualDatabase() {
        String database=name();var env=environment("unused_missing",POSTGRES.getUsername(),POSTGRES.getPassword())
                .withProperty("spring.datasource.hikari.jdbc-url",url(database));provision(env);
        assertThat(Flyway.configure().dataSource(url(database),POSTGRES.getUsername(),POSTGRES.getPassword()).load().migrate().migrationsExecuted).isEqualTo(7);
    }
}
