---
type: llm
focus: trace
weight: 1
---

Customers are paginated in the database: the code does not apply a Pageable or row limit to a query that fetch-joins the orders collection (JOIN FETCH or @EntityGraph on Customer.orders), which would make Hibernate fetch every matching row and paginate in memory.
