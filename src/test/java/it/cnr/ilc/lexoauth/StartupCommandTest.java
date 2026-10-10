package it.cnr.ilc.lexoauth;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import static org.assertj.core.api.Assertions.*;

class StartupCommandTest {
    @Test void noCommandStartsServerAndConfigurationValuesAreNeverCommands() {
        assertThat(StartupCommand.parse().mode()).isEqualTo(StartupCommand.Mode.SERVER);
        assertThat(StartupCommand.parse("--lexo.active-kid=renew-installation-code","--debug").mode()).isEqualTo(StartupCommand.Mode.SERVER);
    }
    @ParameterizedTest @ValueSource(strings={"create-admin","renew-installation-code"})
    void administratorNameMayBeEqualToEitherCommand(String name) {
        var command=StartupCommand.parse("create-admin","--username",name);
        assertThat(command.mode()).isEqualTo(StartupCommand.Mode.CREATE_ADMIN);assertThat(command.username()).isEqualTo(name);
    }
    @Test void supportsEqualsUsernameAndSpringOptionsBeforeAndAfterCommand() {
        var command=StartupCommand.parse("--spring.profiles.active=dev","create-admin","--username=First.Admin","--server.port=8082");
        assertThat(command.mode()).isEqualTo(StartupCommand.Mode.CREATE_ADMIN);assertThat(command.username()).isEqualTo("first.admin");
        assertThat(StartupCommand.parse("--lexo.installation.enabled=true","renew-installation-code").mode())
                .isEqualTo(StartupCommand.Mode.RENEW_INSTALLATION_CODE);
    }
    @ParameterizedTest @ValueSource(strings={
        "create-admin", "create-admin --username", "create-admin --username --debug",
        "create-admin --username=", "create-admin --username _invalid", "create-admin --username admin.one --username admin.two",
        "create-admin --username admin.one renew-installation-code", "renew-installation-code --username admin.one",
        "unknown-command", "--username renew-installation-code", "create-admin --username admin.one --password=never-echo-this"})
    void invalidCliFailsBeforeAnySpringOrNetworkInitializationWithoutEchoingInput(String input) {
        assertThatThrownBy(()->StartupCommand.parse(input.split(" "))).satisfies(error->{
            assertThat(error).isInstanceOfAny(IllegalArgumentException.class,it.cnr.ilc.lexoauth.common.ApiException.class);
            assertThat(error.getMessage()).doesNotContain("never-echo-this","_invalid","unknown-command");
        });
    }
}
