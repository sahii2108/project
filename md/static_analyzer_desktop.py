import sys
import static_analyzer

if __name__ == "__main__":
    # Force desktop GUI mode if run directly without arguments
    if len(sys.argv) == 1:
        sys.argv.append("-d")
    static_analyzer.main()
