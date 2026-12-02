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
 *   <li>{@link #interactive()}: uploads and verifications, 4 threads and a queue of 32,
 *       10 s per job, otherwise 503 (SEC-FICH-05);</li>
 *   <li>{@link #copies()}: generation of marked copies, 2 threads, separated so that a
 *       large campaign never slows down interactive requests (SEC-RESI-05, TS-35).</li>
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
        // 4 running + 32 queued interactive jobs, at most 8 of them for one organisation.
        interactive = new ImageBulkhead(lookup(INTERACTIVE_JNDI), 36, 8, Duration.ofSeconds(10));
        // 2 running + 8 queued copy jobs, at most 2 for one organisation, so that the
        // campaigns of several organisations progress side by side.
        copies = new ImageBulkhead(lookup(COPIES_JNDI), 10, 2, Duration.ofSeconds(60));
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
