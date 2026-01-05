package com.example.loginapirefresh.Repository;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import com.example.loginapirefresh.Entity.User;

public interface UserRepository extends JpaRepository<User, Long> {
	Optional<User> findByUsername(String username);
}