def main():
    """

    Launch the ahold DNS service from the parsed settings.

    """
    from ahold.settings import Settings

    return Settings.instance.launch()


if __name__ == '__main__':
    main()
