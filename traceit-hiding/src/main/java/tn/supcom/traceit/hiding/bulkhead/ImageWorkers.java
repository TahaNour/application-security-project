package tn.supcom.traceit.hiding.bulkhead;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;

import javax.naming.InitialContext;
import javax.naming.NamingException;
import java.time.Duration;
import java.util.concurrent.ExecutorService;

/**
 * The two image pools of TraceIT, ready to inject (C-S1.2, threat TS-35).
 *
 * <ul>
 *   <li>{@link #interactive()}: uploads and verifications, 4 threads, 10 s per job;</li>
 *   <li>{@link #copies()}: generation of marked copies, 2 threads, separated so that a
 *       large campaign never slows down interactive requests.</li>
 * </ul>
 * The executors are the WildFly managed executors created by A (see the module README
 * for the CLI). If they do not exist yet, the default managed executor is used: the
 * semaphores of {@link ImageBulkhead} still enforce the limits, so the bound holds.
 */
@ApplicationScoped
public class ImageWorkers {

    public static final String INTERACTIVE_JNDI = "java:jboss/ee/concurrency/executor/imageExecutor";
    public static final String COPIES_JNDI = "java:jboss/ee/concurrency/executor/copyExecutor";
    static final String DEFAULT_JNDI = "java:comp/DefaultManagedExecutorService";

    private static final System.Logger LOG = System.getLogger(ImageWorkers.class.getName());

    private ImageBulkhead interactive;
    private ImageBulkhead copies;

    @PostConstruct
    void init() {
        // 4 running + 4 queued interactive jobs, at most 2 per organisation.
        interactive = new ImageBulkhead(lookup(INTERACTIVE_JNDI), 8, 2, Duration.ofSeconds(10));
        // 2 running + 2 queued copy jobs, one organisation at a time each.
        copies = new ImageBulkhead(lookup(COPIES_JNDI), 4, 1, Duration.ofSeconds(60));
    }

    public ImageBulkhead interactive() {
        return interactive;
    }

    public ImageBulkhead copies() {
        return copies;
    }

    private static ExecutorService lookup(String name) {
        try {
            InitialContext context = new InitialContext();
            try {
                return (ExecutorService) context.lookup(name);
            } catch (NamingException missing) {
                LOG.log(System.Logger.Level.WARNING,
                        "Managed executor {0} not configured, using the default one", name);
                return (ExecutorService) context.lookup(DEFAULT_JNDI);
            }
        } catch (NamingException e) {
            throw new IllegalStateException("no managed executor available", e);
        }
    }
}
