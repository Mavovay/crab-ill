import duckdb

JSONL_OUTPUT = "output/test_result.jsonl"
DUCK_DB = "output/test_result.db"

# Connect (creates the .db file if it doesn't exist)
con = duckdb.connect(DUCK_DB)

# Create a table from a JSON file with auto-detected schema
con.execute(f"""
    CREATE TABLE my_data AS
    SELECT * FROM read_json_auto({JSONL_OUTPUT})
""")

# Query it back
result = con.execute("SELECT * FROM my_data LIMIT 5").fetchdf()
print(result)
con.close()
