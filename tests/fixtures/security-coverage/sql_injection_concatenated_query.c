void find_user(const char *user_id) {
    char query[256];
    snprintf(query, sizeof(query), "SELECT * FROM users WHERE id = '%s'", user_id);
    database_execute(query);
}
