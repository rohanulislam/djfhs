package com.example.auth.service;

import com.example.auth.dto.AuthResponse;
import com.example.auth.dto.LoginRequest;
import com.example.auth.dto.RegisterRequest;
import com.example.auth.dto.VerifyOtpRequest;
import com.example.auth.entity.Admin;
import com.example.auth.entity.Role;
import com.example.auth.entity.User;
import com.example.auth.repository.AdminRepository;
import com.example.auth.repository.UserRepository;
import com.example.auth.security.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Random;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final AdminRepository adminRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;
    private final EmailService emailService;

    // ── REGISTER ─────────────────────────────────────────────────────────────
    public AuthResponse register(RegisterRequest request) {
        Role role = (request.getRole() != null) ? request.getRole() : Role.USER;

        if (role == Role.USER) {
            if (userRepository.existsByEmail(request.getEmail()))
                throw new RuntimeException("Email is already in use");
            if (userRepository.existsByUsername(request.getUsername()))
                throw new RuntimeException("Username is already taken");

            String otp = generateOtp();

            User user = User.builder()
                    .username(request.getUsername())
                    .firstName(request.getFirstName())
                    .lastName(request.getLastName())
                    .email(request.getEmail())
                    .password(passwordEncoder.encode(request.getPassword()))
                    .role(Role.USER)
                    .active(false)
                    .otp(otp)
                    .otpExpiry(LocalDateTime.now().plusMinutes(10))
                    .requiresOtp(false)
                    .build();

            userRepository.save(user);
            sendEmail(user.getEmail(), otp);

            return AuthResponse.builder()
                    .message("User registered. Check your email for the OTP.")
                    .build();

        } else {
            if (adminRepository.existsByEmail(request.getEmail()))
                throw new RuntimeException("Admin email is already in use");
            if (adminRepository.existsByUsername(request.getUsername()))
                throw new RuntimeException("Admin username is already taken");

            String otp = generateOtp();

            Admin admin = Admin.builder()
                    .username(request.getUsername())
                    .firstName(request.getFirstName())
                    .lastName(request.getLastName())
                    .email(request.getEmail())
                    .password(passwordEncoder.encode(request.getPassword()))
                    .role(Role.ADMIN)
                    .active(false)
                    .otp(otp)
                    .otpExpiry(LocalDateTime.now().plusMinutes(10))
                    .build();

            adminRepository.save(admin);
            sendEmail("it23034@mbstu.ac.bd",
                    "Admin registration request for: " + request.getEmail() + "\nOTP: " + otp);

            return AuthResponse.builder()
                    .message("Admin registered. Awaiting approval — OTP sent to super-admin.")
                    .build();
        }
    }

    // ── VERIFY USER OTP (account activation) ─────────────────────────────────
    public AuthResponse verifyOtp(VerifyOtpRequest request) {
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("User not found"));

        if (user.isActive())
            throw new RuntimeException("Account is already verified");
        if (user.getOtp() == null || !user.getOtp().equals(request.getOtp()))
            throw new RuntimeException("Invalid OTP");
        if (user.getOtpExpiry() == null || user.getOtpExpiry().isBefore(LocalDateTime.now()))
            throw new RuntimeException("OTP has expired");

        user.setActive(true);
        user.setOtp(null);
        user.setOtpExpiry(null);
        userRepository.save(user);

        return AuthResponse.builder()
                .message("Account verified. You can now log in.")
                .build();
    }

    // ── VERIFY ADMIN REGISTRATION (super-admin approval) ─────────────────────
    public AuthResponse verifyAdminRegistration(VerifyOtpRequest request) {
        Admin admin = adminRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("Admin not found"));

        if (admin.isActive())
            throw new RuntimeException("Admin account is already verified");
        if (admin.getOtp() == null || !admin.getOtp().equals(request.getOtp()))
            throw new RuntimeException("Invalid OTP");
        if (admin.getOtpExpiry() == null || admin.getOtpExpiry().isBefore(LocalDateTime.now()))
            throw new RuntimeException("OTP has expired");

        admin.setActive(true);
        admin.setOtp(null);
        admin.setOtpExpiry(null);
        adminRepository.save(admin);

        return AuthResponse.builder()
                .message("Admin verified and activated successfully.")
                .build();
    }

    // ── LOGIN ─────────────────────────────────────────────────────────────────
    public AuthResponse login(LoginRequest request) {
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getEmail(), request.getPassword())
        );

        if (request.getRole() == Role.USER) {
            User user = userRepository.findByEmail(request.getEmail())
                    .orElseThrow(() -> new RuntimeException("User not found"));

            if (!user.isActive())
                throw new RuntimeException("Account not activated. Please verify your OTP first.");

            if (user.isRequiresOtp()) {
                String otp = generateOtp();
                user.setOtp(otp);
                user.setOtpExpiry(LocalDateTime.now().plusMinutes(5));
                userRepository.save(user);
                sendEmail(user.getEmail(), otp);
                return AuthResponse.builder()
                        .message("OTP sent to your email. Please verify to complete login.")
                        .build();
            }

            return AuthResponse.builder()
                    .token(jwtService.generateToken(user))
                    .message("Logged in successfully as USER")
                    .build();

        } else if (request.getRole() == Role.ADMIN) {
            Admin admin = adminRepository.findByEmail(request.getEmail())
                    .orElseThrow(() -> new RuntimeException("Admin not found"));

            if (!admin.isActive())
                throw new RuntimeException("Admin account not activated. Awaiting super-admin approval.");

            return AuthResponse.builder()
                    .token(jwtService.generateToken(admin))
                    .message("Logged in successfully as ADMIN")
                    .build();
        }

        throw new RuntimeException("Invalid role specified");
    }

    // ── VERIFY LOGIN OTP (after user logs out) ────────────────────────────────
    public AuthResponse verifyLogin(VerifyOtpRequest request) {
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("User not found"));

        if (!user.isRequiresOtp())
            throw new RuntimeException("OTP verification is not required for this account");
        if (user.getOtp() == null || !user.getOtp().equals(request.getOtp()))
            throw new RuntimeException("Invalid OTP");
        if (user.getOtpExpiry() != null && user.getOtpExpiry().isBefore(LocalDateTime.now()))
            throw new RuntimeException("OTP has expired");

        user.setRequiresOtp(false);
        user.setOtp(null);
        user.setOtpExpiry(null);
        userRepository.save(user);

        return AuthResponse.builder()
                .token(jwtService.generateToken(user))
                .message("Logged in successfully after OTP verification")
                .build();
    }

    // ── LOGOUT ────────────────────────────────────────────────────────────────
    public AuthResponse logout(String email) {
        User user = userRepository.findByEmail(email).orElse(null);
        if (user != null) {
            user.setRequiresOtp(true);
            userRepository.save(user);
            return AuthResponse.builder()
                    .message("Logged out. OTP will be required on next login.")
                    .build();
        }

        Admin admin = adminRepository.findByEmail(email).orElse(null);
        if (admin != null) {
            return AuthResponse.builder().message("Admin logged out successfully.").build();
        }

        throw new RuntimeException("User/Admin not found");
    }

    // ── HELPERS ───────────────────────────────────────────────────────────────
    private String generateOtp() {
        return String.valueOf(100000 + new Random().nextInt(900000));
    }

    private void sendEmail(String to, String otp) {
        try {
            emailService.sendOtpEmail(to, otp);
        } catch (Exception e) {
            System.err.println("Failed to send email to " + to + ": " + e.getMessage());
        }
    }
}
