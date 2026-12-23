package com.acme.crm.customer;

public record CustomerDto(Long id, String name, String email, String phone) {

    static CustomerDto from(Customer customer) {
        return new CustomerDto(customer.getId(), customer.getName(), customer.getEmail(), customer.getPhone());
    }
}
