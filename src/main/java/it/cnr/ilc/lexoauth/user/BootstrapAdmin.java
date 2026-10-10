package it.cnr.ilc.lexoauth.user;

import it.cnr.ilc.lexoauth.common.Validation;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.transaction.PlatformTransactionManager;

@Component
public class BootstrapAdmin {
    private final UserService service;
    private final UserRepository users;
    private final JdbcTemplate db;
    private final TransactionTemplate tx;
    public BootstrapAdmin(UserService service,UserRepository users,JdbcTemplate db,PlatformTransactionManager transactions) {
        this.service=service; this.users=users; this.db=db; this.tx=new TransactionTemplate(transactions);
    }
    public boolean create(String name,String password) {
        return createInitial(name,password,"bootstrap-cli").isPresent();
    }
    public Optional<UserView> createInitial(String name,String password,String requestId) {
        Validation.username(name); Validation.password(password);
        return Optional.ofNullable(tx.execute(status->{
            users.lockAdmins();
            if(db.queryForObject("SELECT count(*) FROM users WHERE role='ADMINISTRATOR'",Long.class)>0) return null;
            var created=service.insert(null,null,new UserService.Create(name,password,Role.ADMINISTRATOR,null,null,List.of()),requestId);
            db.update("UPDATE installation_state SET completed_at=now(),administrator_id=?,token_hash=NULL,token_expires_at=NULL WHERE id",created.id());
            return created;
        }));
    }
    public void run(String[] args) {
        String name=null;
        for(int i=0;i<args.length-1;i++) if("--username".equals(args[i])) name=args[i+1];
        if(name==null) throw new IllegalArgumentException("Usage: create-admin --username <username>; password from console or stdin");
        char[] input;
        if(System.console()!=null) input=System.console().readPassword("Temporary password: ");
        else {
            var scanner=new Scanner(System.in,java.nio.charset.StandardCharsets.UTF_8);
            input=scanner.hasNextLine()?scanner.nextLine().toCharArray():new char[0];
        }
        try { System.out.println(create(name,new String(input))?"Initial administrator created; password change required":"Bootstrap skipped: an administrator already exists"); }
        finally { Arrays.fill(input,'\0'); }
    }
}
