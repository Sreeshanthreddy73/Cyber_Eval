import sqlite3
import sys

def run_query(query):
    try:
        conn = sqlite3.connect('database.db')
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        print(f"\nExecuting Query: {query}\n" + "-"*50)
        cursor.execute(query)
        
        if query.strip().upper().startswith('SELECT'):
            rows = cursor.fetchall()
            if not rows:
                print("No results found.")
            else:
                # Print headers
                headers = [description[0] for description in cursor.description]
                print(" | ".join(headers))
                print("-" * (len(headers) * 10))
                
                # Print rows
                for row in rows:
                    print(" | ".join(str(item) for item in row))
        else:
            conn.commit()
            print("Query executed successfully (Changes saved).")
            
        conn.close()
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    if len(sys.argv) > 1:
        # Run command line argument if provided
        run_query(sys.argv[1])
    else:
        # Interactive mode
        print("db_query Tool - Type 'exit' to quit")
        while True:
            q = input("\nSQL> ")
            if q.lower() == 'exit':
                break
            run_query(q)
