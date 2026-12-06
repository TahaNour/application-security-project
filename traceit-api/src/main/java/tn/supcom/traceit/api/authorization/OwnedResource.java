package tn.supcom.traceit.api.authorization;

import jakarta.interceptor.InterceptorBinding;
import jakarta.enterprise.util.Nonbinding;

import java.lang.annotation.Documented;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.lang.annotation.ElementType;

@Documented
@InterceptorBinding
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.METHOD, ElementType.TYPE})
public @interface OwnedResource {

    @Nonbinding
    Class<?> entity() default Void.class;

    @Nonbinding
    int idParameter() default 0;

    @Nonbinding
    String[] roles() default {};
}
