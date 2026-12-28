### Fixed

- A ClickHouse service now refuses, before any change, a declared database that exists without Cloudfall's comment, whatever its engine, and a declared owner whose user exists without Cloudfall's role, rather than adopting the database or setting the user's password and grants; a new owner gets Cloudfall's role in the same client run that creates it, so a converge stopped later leaves an owner the next converge finishes (#770)
