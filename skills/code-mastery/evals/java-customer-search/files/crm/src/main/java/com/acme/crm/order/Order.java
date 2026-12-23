package com.acme.crm.order;

import java.time.Instant;

import com.acme.crm.customer.Customer;

import jakarta.persistence.*;

@Entity
@Table(name = "orders")
public class Order {

    public enum Status { PENDING, PAID, SHIPPED, CANCELLED }

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "customer_id", nullable = false, updatable = false)
    private Customer customer;

    @Column(name = "total_cents", nullable = false)
    private long totalCents;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Status status;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected Order() { }

    public Long getId() { return id; }
    public Customer getCustomer() { return customer; }
    public long getTotalCents() { return totalCents; }
    public Status getStatus() { return status; }
    public Instant getCreatedAt() { return createdAt; }
}
