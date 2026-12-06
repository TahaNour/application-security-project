package tn.supcom.traceit.api.persistence;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import jakarta.transaction.Transactional;

import tn.supcom.traceit.api.auth.AuthAccountStore;
import tn.supcom.traceit.api.auth.Argon2IdentityStore;
import tn.supcom.traceit.api.persistence.entity.Utilisateur;

import java.util.Optional;
import java.util.UUID;

@ApplicationScoped
public class JpaAuthAccountStore implements AuthAccountStore {

    @PersistenceContext(unitName = "traceitPU")
    EntityManager em;

    @Override
    @Transactional(Transactional.TxType.REQUIRED)
    public Optional<Argon2IdentityStore.Account> findByEmail(
            String normalizedEmail) {

        if (normalizedEmail == null
                || normalizedEmail.isBlank()
                || normalizedEmail.length() > 254) {

            return Optional.empty();
        }

        return em.createQuery(
                """
                SELECT u
                FROM Utilisateur u
                WHERE u.email = :email
                AND u.passwordHash IS NOT NULL
                """,
                Utilisateur.class
        )
        .setParameter("email", normalizedEmail)
        .getResultList()
        .stream()
        .findFirst()
        .map(user -> new Argon2IdentityStore.Account(
                user.getId(),
                user.getEmail(),
                user.getPasswordHash(),
                user.isEnabled()
        ));
    }

    @Override
    @Transactional(Transactional.TxType.REQUIRED)
    public Optional<Profile> findById(UUID userId) {

        if (userId == null) {
            return Optional.empty();
        }

        Utilisateur user =
                em.find(Utilisateur.class, userId);

        if (user == null) {
            return Optional.empty();
        }

        return Optional.of(
                new Profile(
                        user.getId(),
                        user.isEnabled(),
                        user.isMfaRequired(),
                        user.getRoles(),
                        user.getEncryptedTotpSecret()
                )
        );
    }

    @Override
    @Transactional(Transactional.TxType.REQUIRES_NEW)
    public boolean acceptTotpCounter(
            UUID userId,
            byte[] expectedEncryptedSecret,
            long counter) {

        if (userId == null
                || expectedEncryptedSecret == null
                || expectedEncryptedSecret.length == 0
                || counter < 0) {

            return false;
        }

        int updatedRows = em.createNativeQuery(
                """
                UPDATE utilisateur
                SET last_totp_counter = :counter
                WHERE id = :id
                AND enabled = TRUE
                AND encrypted_totp_secret = :secret
                AND (
                    last_totp_counter IS NULL
                    OR last_totp_counter < :counter
                )
                """
        )
        .setParameter("counter", counter)
        .setParameter("id", userId)
        .setParameter(
                "secret",
                expectedEncryptedSecret.clone()
        )
        .executeUpdate();

        return updatedRows == 1;
    }
}
